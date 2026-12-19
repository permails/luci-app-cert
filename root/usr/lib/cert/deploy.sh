#!/bin/sh

CERT_DIR=${CERT_DIR:-/etc/ssl/cert}
RUN_DIR=${RUN_DIR:-/var/run/cert}
LOG_TAG=cert

. /lib/functions.sh
. /usr/lib/cert/functions.sh

write_deploy_status() {
	local cfg="$1"
	local state="$2"
	local message="$3"
	local clean_msg
	clean_msg=$(printf '%s' "$message" | tr '\r\n' '  ')
	mkdir -p "$RUN_DIR"
	{
		printf 'state=%s\n' "$state"
		printf 'time=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
		printf 'message=%s\n' "$clean_msg"
	} > "$RUN_DIR/deploy.$cfg"
}

validate_domain() {
	local d="$1"
	case "$d" in
		""|*[!A-Za-z0-9._*-]*|*..*|*/*|.*|*.)
			return 1
			;;
		*)
			return 0
			;;
	esac
}

validate_dest_path() {
	local p="$1"
	case "$p" in
		""|*[!A-Za-z0-9_./@-]*|/*../*|*/..)
			return 1
			;;
		/*)
			case "$p" in
				"$CERT_DIR"/*) return 1 ;;
			esac
			return 0
			;;
		*)
			return 1
			;;
	esac
}

install_one_file() {
	local src="$1"
	local dst="$2"
	local mode="$3"
	local method="$4"
	local dir tmp

	[ -n "$dst" ] || return 0
	if ! validate_dest_path "$dst"; then
		log err "deploy: invalid destination path '$dst'"
		return 1
	fi
	if [ ! -f "$src" ]; then
		log err "deploy: source file missing '$src'"
		return 1
	fi

	dir=$(dirname -- "$dst")
	if ! mkdir -p "$dir"; then
		log err "deploy: failed to create directory '$dir'"
		return 1
	fi

	if [ "$method" = "symlink" ]; then
		if ! ln -sf "$src" "$dst"; then
			log err "deploy: failed symlinking '$dst' -> '$src'"
			return 1
		fi
	else
		tmp="${dst}.certtmp.$$"
		if ! cp -f "$src" "$tmp" || ! chmod "$mode" "$tmp" || ! mv -f "$tmp" "$dst"; then
			rm -f "$tmp" 2>/dev/null
			log err "deploy: failed writing '$dst'"
			return 1
		fi
	fi
	return 0
}

_deploy_one_target() {
	local cfg="$1"
	local enabled domain name method cert_path fullchain_path key_path combined_path ca_path reload_cmd
	local files_count=0

	if [ -n "${ONLY_TARGET:-}" ] && [ "$cfg" != "$ONLY_TARGET" ]; then
		return 0
	fi

	config_get_bool enabled "$cfg" enabled 1
	if [ -z "${ONLY_TARGET:-}" ] && [ "$enabled" != 1 ]; then
		return 0
	fi

	config_get domain "$cfg" domain ""
	[ -n "$domain" ] || return 0
	config_get name "$cfg" name "$cfg"

	if ! validate_domain "$domain"; then
		log err "deploy[$name]: invalid domain '$domain'"
		if [ -n "${ONLY_TARGET:-}" ]; then
			TOTAL_COUNT=$((TOTAL_COUNT + 1))
			write_deploy_status "$cfg" "failed" "Invalid domain: $domain"
			FAIL_COUNT=$((FAIL_COUNT + 1))
		fi
		return 0
	fi
	if [ -n "${FILTER_DOMAIN:-}" ] && [ "$domain" != "$FILTER_DOMAIN" ]; then
		return 0
	fi

	config_get method "$cfg" method "copy"
	config_get nginx_server "$cfg" nginx_server ""
	config_get cert_path "$cfg" cert_path ""
	config_get fullchain_path "$cfg" fullchain_path ""
	config_get key_path "$cfg" key_path ""
	config_get combined_path "$cfg" combined_path ""
	config_get ca_path "$cfg" ca_path ""
	config_get reload_cmd "$cfg" reload_cmd ""

	TOTAL_COUNT=$((TOTAL_COUNT + 1))

	if [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		log err "deploy[$name]: issued certificate files for '$domain' not found in $CERT_DIR"
		write_deploy_status "$cfg" "failed" "Missing source certificate files for $domain"
		FAIL_COUNT=$((FAIL_COUNT + 1))
		return 0
	fi

	if [ "$method" = "nginx_bind" ]; then
		if [ -z "$nginx_server" ]; then
			log err "deploy[$name]: missing nginx_server for nginx_bind"
			write_deploy_status "$cfg" "failed" "Missing nginx_server"
			FAIL_COUNT=$((FAIL_COUNT + 1))
			return 0
		fi
		if ! _apply_nginx_bind "$nginx_server" "$domain" >/dev/null 2>&1; then
			write_deploy_status "$cfg" "failed" "Failed binding nginx '$nginx_server' to $domain"
			FAIL_COUNT=$((FAIL_COUNT + 1))
			return 0
		fi
		write_deploy_status "$cfg" "success" "Bound nginx '$nginx_server' to $domain"
		OK_COUNT=$((OK_COUNT + 1))
		return 0
	fi

	for spec in \
		"cert:$cert_path:$CERT_DIR/$domain.crt:644" \
		"fullchain:$fullchain_path:$CERT_DIR/$domain.fullchain.crt:644" \
		"ca:$ca_path:$CERT_DIR/$domain.chain.crt:644" \
		"key:$key_path:$CERT_DIR/$domain.key:600" \
		"combined:$combined_path:$CERT_DIR/$domain.combined.crt:600"
	do
		local kind dst src mode
		kind=${spec%%:*}
		spec=${spec#*:}
		dst=${spec%%:*}
		spec=${spec#*:}
		src=${spec%%:*}
		mode=${spec#*:}
		[ -n "$dst" ] || continue
		if ! install_one_file "$src" "$dst" "$mode" "$method"; then
			log err "deploy[$name]: failed installing $kind to $dst"
			write_deploy_status "$cfg" "failed" "Failed installing $kind to $dst"
			FAIL_COUNT=$((FAIL_COUNT + 1))
			return 0
		fi
		files_count=$((files_count + 1))
	done

	if [ "$files_count" -eq 0 ] && [ -z "$reload_cmd" ]; then
		log err "deploy[$name]: no destination file paths configured"
		write_deploy_status "$cfg" "failed" "No destination file paths configured"
		FAIL_COUNT=$((FAIL_COUNT + 1))
		return 0
	fi

	if [ -n "$reload_cmd" ]; then
		if [ "$(printf '%s' "$reload_cmd" | tr -cd '\r\n' | wc -c)" -gt 0 ]; then
			log err "deploy[$name]: reload command must be a single line"
			write_deploy_status "$cfg" "failed" "Reload command must be a single line"
			FAIL_COUNT=$((FAIL_COUNT + 1))
			return 0
		fi
		local cmd_out
		if ! cmd_out=$(sh -c "$reload_cmd" 2>&1); then
			log err "deploy[$name]: reload command failed: $reload_cmd"
			log_lines err "deploy[$name]" "$cmd_out"
			write_deploy_status "$cfg" "failed" "Installed $files_count file(s), reload failed: $cmd_out"
			FAIL_COUNT=$((FAIL_COUNT + 1))
			return 0
		fi
	fi

	log info "deploy[$name]: installed $files_count file(s) for $domain"
	write_deploy_status "$cfg" "success" "Installed $files_count file(s)"
	OK_COUNT=$((OK_COUNT + 1))
}

run_domain() {
	FILTER_DOMAIN="${1:-}"
	ONLY_TARGET="${2:-}"
	TOTAL_COUNT=0
	OK_COUNT=0
	FAIL_COUNT=0
	export FILTER_DOMAIN ONLY_TARGET

	config_load cert
	config_foreach _deploy_one_target deploy

	if [ -n "$ONLY_TARGET" ] && [ "$TOTAL_COUNT" -eq 0 ]; then
		log_err_msg "deploy: target '$ONLY_TARGET' not found."
		return 1
	fi

	if [ "$FAIL_COUNT" -gt 0 ]; then
		log_err_msg "deploy: deployed $OK_COUNT/$TOTAL_COUNT target(s) with $FAIL_COUNT failure(s)."
		return 1
	fi

	if [ "$TOTAL_COUNT" -gt 0 ]; then
		echo "Deployed $OK_COUNT target(s) successfully."
	else
		echo "No active deploy targets configured."
	fi
	return 0
}

_nginx_deploy_id() {
	local safe_srv
	safe_srv=$(printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_')
	printf 'deploy_nginx_%s\n' "$safe_srv"
}

_upsert_nginx_deploy_rule() {
	local server="$1"
	local domain="$2"
	local cfg_id
	cfg_id=$(_nginx_deploy_id "$server")
	uci -q batch >/dev/null <<-EOF
		set cert.${cfg_id}=deploy
		set cert.${cfg_id}.name='luci-nginx (${server})'
		set cert.${cfg_id}.domain='${domain}'
		set cert.${cfg_id}.enabled='1'
		set cert.${cfg_id}.method='nginx_bind'
		set cert.${cfg_id}.nginx_server='${server}'
		set cert.${cfg_id}.reload_cmd='/etc/init.d/nginx reload'
		delete cert.${cfg_id}.cert_path
		delete cert.${cfg_id}.fullchain_path
		delete cert.${cfg_id}.key_path
		delete cert.${cfg_id}.combined_path
		commit cert
	EOF
}

_remove_nginx_deploy_rule() {
	local cfg_id
	cfg_id=$(_nginx_deploy_id "$1")
	uci -q delete "cert.${cfg_id}" >/dev/null 2>&1 || true
	uci -q commit cert >/dev/null 2>&1 || true
	rm -f "$RUN_DIR/deploy.$cfg_id" 2>/dev/null || true
}

_apply_nginx_bind() {
	local server="${1:-}"
	local domain="${2:-}"
	local cmd_out

	case "$server" in
		""|*[!A-Za-z0-9_.-]*)
			log_err_msg "nginx_bind: invalid nginx server name '$server'"
			return 1
			;;
	esac
	if ! validate_domain "$domain" || [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		log_err_msg "nginx_bind: issued certificate for '$domain' not found in $CERT_DIR"
		return 1
	fi
	if ! command -v nginx-util >/dev/null 2>&1; then
		log_err_msg "nginx_bind: nginx-util not installed"
		return 1
	fi

	if ! cmd_out=$(nginx-util add_ssl "$server" acme "$CERT_DIR/$domain.fullchain.crt" "$CERT_DIR/$domain.key" 2>&1); then
		log err "nginx_bind: failed binding '$server' to $domain"
		log_lines err "nginx-util" "$cmd_out"
		[ -n "$cmd_out" ] && printf '%s\n' "$cmd_out" >&2
		return 1
	fi
	if [ -x /etc/init.d/nginx ]; then
		if ! cmd_out=$(/etc/init.d/nginx reload 2>&1); then
			log err "nginx_bind: failed reloading nginx for '$server'"
			log_lines err "nginx" "$cmd_out"
			[ -n "$cmd_out" ] && printf '%s\n' "$cmd_out" >&2
			return 1
		fi
	fi
	log info "nginx: bound '$server' to $domain"
	return 0
}

_apply_nginx_unbind() {
	local server="${1:-}"
	local cmd_out

	case "$server" in
		""|*[!A-Za-z0-9_.-]*)
			log_err_msg "nginx_unbind: invalid nginx server name '$server'"
			return 1
			;;
	esac
	if ! command -v nginx-util >/dev/null 2>&1; then
		log_err_msg "nginx_unbind: nginx-util not installed"
		return 1
	fi

	nginx-util del_ssl "$server" acme >/dev/null 2>&1 || true
	if [ "$server" = "_lan" ]; then
		if ! cmd_out=$(nginx-util add_ssl _lan 2>&1); then
			log err "nginx_unbind: failed restoring default SSL for _lan"
			log_lines err "nginx-util" "$cmd_out"
			[ -n "$cmd_out" ] && printf '%s\n' "$cmd_out" >&2
			return 1
		fi
	fi
	if [ -x /etc/init.d/nginx ]; then
		if ! cmd_out=$(/etc/init.d/nginx reload 2>&1); then
			log err "nginx_unbind: failed reloading nginx after restoring '$server'"
			log_lines err "nginx" "$cmd_out"
			[ -n "$cmd_out" ] && printf '%s\n' "$cmd_out" >&2
			return 1
		fi
	fi
	log info "nginx: restored default SSL for '$server'"
	return 0
}

nginx_bind() {
	local server="${1:-}"
	local domain="${2:-}"
	_apply_nginx_bind "$server" "$domain" || return 1
	_upsert_nginx_deploy_rule "$server" "$domain"
	write_deploy_status "$(_nginx_deploy_id "$server")" "success" "Bound nginx '$server' to $domain"
	echo "Bound luci-nginx server '$server' to $domain."
}

nginx_unbind() {
	local server="${1:-}"
	_apply_nginx_unbind "$server" || return 1
	_remove_nginx_deploy_rule "$server"
	echo "Restored default SSL configuration for nginx server '$server'."
}

_upsert_deploy_rule() {
	local cfg_id="$1"
	local name="$2"
	local domain="$3"
	local fullchain_path="$4"
	local key_path="$5"
	local reload_cmd="$6"

	uci -q batch >/dev/null <<-EOF
		set cert.${cfg_id}=deploy
		set cert.${cfg_id}.name='${name}'
		set cert.${cfg_id}.domain='${domain}'
		set cert.${cfg_id}.enabled='1'
		set cert.${cfg_id}.method='copy'
		set cert.${cfg_id}.fullchain_path='${fullchain_path}'
		set cert.${cfg_id}.key_path='${key_path}'
		set cert.${cfg_id}.reload_cmd='${reload_cmd}'
		delete cert.${cfg_id}.cert_path
		delete cert.${cfg_id}.combined_path
		commit cert
	EOF
}

_nginx_test_ok() {
	if command -v nginx >/dev/null 2>&1; then
		if [ -f /var/lib/nginx/uci.conf ]; then
			nginx -t -c /var/lib/nginx/uci.conf >/dev/null 2>&1 && return 0
		fi
		nginx -t >/dev/null 2>&1 && return 0
		return 1
	fi
	return 0
}

proxy_enable() {
	local svc="${1:-}"
	local domain="${2:-}"
	local cmd_out

	if ! validate_domain "$domain" || [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		log_err_msg "proxy_enable: issued certificate for '$domain' not found in $CERT_DIR"
		return 1
	fi

	case "$svc" in
		ttyd)
			uci -q get ttyd.@ttyd[0] >/dev/null 2>&1 || {
				log_err_msg "proxy_enable: ttyd UCI section not found"
				return 1
			}
			local cur_lan_cert
			cur_lan_cert=$(uci -q get nginx._lan.ssl_certificate 2>/dev/null || true)
			if uci -q get nginx._lan >/dev/null 2>&1 && [ "$cur_lan_cert" != "$CERT_DIR/$domain.fullchain.crt" ]; then
				nginx_bind "_lan" "$domain" || return 1
			fi
			local port loc_file bak_loc=""
			port=$(uci -q get ttyd.@ttyd[0].port 2>/dev/null || true)
			port=${port:-7681}
			loc_file="/etc/nginx/conf.d/ttyd.locations"
			mkdir -p /etc/nginx/conf.d
			if [ -f "$loc_file" ]; then
				bak_loc="${loc_file}.certbak.$$"
				cp -f "$loc_file" "$bak_loc" 2>/dev/null || bak_loc=""
			fi
			cat > "$loc_file" <<-EOF
				location /ttyd/ {
				    proxy_pass http://127.0.0.1:${port}/;
				    proxy_http_version 1.1;
				    proxy_set_header Upgrade \$http_upgrade;
				    proxy_set_header Connection "upgrade";
				    proxy_set_header Host \$host;
				}
			EOF
			if ! _nginx_test_ok; then
				if [ -n "$bak_loc" ] && [ -f "$bak_loc" ]; then
					mv -f "$bak_loc" "$loc_file"
				else
					rm -f "$loc_file"
				fi
				log_err_msg "proxy_enable: nginx config test failed for ttyd.locations"
				return 1
			fi
			[ -n "$bak_loc" ] && rm -f "$bak_loc" 2>/dev/null
			uci -q batch >/dev/null <<-EOF
				set ttyd.@ttyd[0].url_override='/ttyd/'
				set ttyd.@ttyd[0].ssl='0'
				set ttyd.@ttyd[0].interface='@loopback'
				delete ttyd.@ttyd[0].ssl_cert
				delete ttyd.@ttyd[0].ssl_key
				commit ttyd
			EOF
			[ -x /etc/init.d/ttyd ] && /etc/init.d/ttyd restart >/dev/null 2>&1 || true
			if [ -x /etc/init.d/nginx ]; then
				if ! cmd_out=$(/etc/init.d/nginx reload 2>&1); then
					log_err_msg "proxy_enable: failed reloading nginx for ttyd: $cmd_out"
					return 1
				fi
			fi
			log info "proxy_enable: enabled nginx reverse proxy for ttyd (/ttyd/ -> 127.0.0.1:${port})"
			echo "Enabled Nginx reverse proxy for ttyd (/ttyd/ -> 127.0.0.1:${port})."
			;;
		openlist)
			uci -q get openlist.config >/dev/null 2>&1 || {
				log_err_msg "proxy_enable: openlist UCI section not found"
				return 1
			}
			local http_port https_port conf_file bak_conf=""
			http_port=$(uci -q get openlist.config.listen_http_port 2>/dev/null || true)
			http_port=${http_port:-5244}
			case "$http_port" in
				*[!0-9]*|"") http_port=5244 ;;
			esac
			https_port=$((http_port + 1))
			[ "$https_port" -gt 65535 ] && https_port=5245
			_upsert_deploy_rule "deploy_openlist" "openlist" "$domain" "/etc/ssl/openlist.crt" "/etc/ssl/openlist.key" "/etc/init.d/nginx reload"
			run_domain "$domain" "deploy_openlist" || return 1
			conf_file="/etc/nginx/conf.d/cert-proxy-openlist.conf"
			mkdir -p /etc/nginx/conf.d
			if [ -f "$conf_file" ]; then
				bak_conf="${conf_file}.certbak.$$"
				cp -f "$conf_file" "$bak_conf" 2>/dev/null || bak_conf=""
			fi
			cat > "$conf_file" <<-EOF
				server {
				    listen ${https_port} ssl;
				    listen [::]:${https_port} ssl;
				    server_name _;

				    ssl_certificate /etc/ssl/openlist.crt;
				    ssl_certificate_key /etc/ssl/openlist.key;
				    ssl_session_timeout 1d;
				    ssl_protocols TLSv1.2 TLSv1.3;

				    error_page 497 =301 https://\$host:\$server_port\$request_uri;
				    client_max_body_size 0;

				    location / {
				        proxy_pass http://127.0.0.1:${http_port};
				        proxy_http_version 1.1;
				        proxy_set_header Upgrade \$http_upgrade;
				        proxy_set_header Connection "upgrade";
				        proxy_set_header Host \$host;
				        proxy_set_header X-Real-IP \$remote_addr;
				        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
				        proxy_set_header X-Forwarded-Proto https;
				        proxy_buffering off;
				        proxy_request_buffering off;
				    }
				}
			EOF
			if ! _nginx_test_ok; then
				if [ -n "$bak_conf" ] && [ -f "$bak_conf" ]; then
					mv -f "$bak_conf" "$conf_file"
				else
					rm -f "$conf_file"
				fi
				log_err_msg "proxy_enable: nginx config test failed for openlist"
				return 1
			fi
			[ -n "$bak_conf" ] && rm -f "$bak_conf" 2>/dev/null
			if [ -x /etc/init.d/nginx ]; then
				if ! cmd_out=$(/etc/init.d/nginx reload 2>&1); then
					log_err_msg "proxy_enable: failed reloading nginx for openlist: $cmd_out"
					return 1
				fi
			fi
			log info "proxy_enable: enabled nginx HTTPS proxy for openlist (${https_port} -> 127.0.0.1:${http_port})"
			echo "Enabled Nginx HTTPS reverse proxy for openlist (${https_port} SSL -> 127.0.0.1:${http_port})."
			;;
		*)
			log_err_msg "proxy_enable: unsupported service '$svc'"
			return 1
			;;
	esac
}

uhttpd_bind() {
	local section="${1:-main}"
	local domain="${2:-}"
	local cp kp lhttps safe_sec cfg_id

	case "$section" in
		""|*[!A-Za-z0-9_.-]*)
			log_err_msg "uhttpd_bind: invalid uhttpd section '$section'"
			return 1
			;;
	esac
	if ! validate_domain "$domain" || [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		log_err_msg "uhttpd_bind: issued certificate for '$domain' not found in $CERT_DIR"
		return 1
	fi
	uci -q get "uhttpd.${section}" >/dev/null 2>&1 || {
		log_err_msg "uhttpd_bind: uhttpd section '$section' not found"
		return 1
	}

	cp=$(uci -q get "uhttpd.${section}.cert" 2>/dev/null || true)
	kp=$(uci -q get "uhttpd.${section}.key" 2>/dev/null || true)
	if [ -z "$cp" ] || [ -z "$kp" ]; then
		if [ "$section" = "main" ]; then
			cp=${cp:-/etc/uhttpd.crt}
			kp=${kp:-/etc/uhttpd.key}
		else
			cp=${cp:-"/etc/ssl/uhttpd-${section}.crt"}
			kp=${kp:-"/etc/ssl/uhttpd-${section}.key"}
		fi
		uci -q set "uhttpd.${section}.cert=${cp}"
		uci -q set "uhttpd.${section}.key=${kp}"
	fi
	lhttps=$(uci -q get "uhttpd.${section}.listen_https" 2>/dev/null || true)
	if [ -z "$lhttps" ] && [ "$section" = "main" ]; then
		uci -q add_list "uhttpd.${section}.listen_https=0.0.0.0:443"
		uci -q add_list "uhttpd.${section}.listen_https=[::]:443"
	fi
	uci -q commit uhttpd

	safe_sec=$(printf '%s' "$section" | tr -c 'A-Za-z0-9_' '_')
	cfg_id="deploy_uhttpd_${safe_sec}"
	_upsert_deploy_rule "$cfg_id" "uhttpd (${section})" "$domain" "$cp" "$kp" "/etc/init.d/uhttpd restart"
	run_domain "$domain" "$cfg_id"
}

service_tls_enable() {
	local svc="${1:-}"
	local domain="${2:-}"
	local cp kp

	if ! validate_domain "$domain" || [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		log_err_msg "service_tls_enable: issued certificate for '$domain' not found in $CERT_DIR"
		return 1
	fi

	case "$svc" in
		ttyd)
			uci -q get ttyd.@ttyd[0] >/dev/null 2>&1 || {
				log_err_msg "service_tls_enable: ttyd UCI section not found"
				return 1
			}
			cp=$(uci -q get ttyd.@ttyd[0].ssl_cert 2>/dev/null || true)
			kp=$(uci -q get ttyd.@ttyd[0].ssl_key 2>/dev/null || true)
			cp=${cp:-/etc/ssl/ttyd.crt}
			kp=${kp:-/etc/ssl/ttyd.key}
			uci -q batch >/dev/null <<-EOF
				set ttyd.@ttyd[0].ssl='1'
				set ttyd.@ttyd[0].ssl_cert='${cp}'
				set ttyd.@ttyd[0].ssl_key='${kp}'
				delete ttyd.@ttyd[0].url_override
				commit ttyd
			EOF
			if [ "$(uci -q get ttyd.@ttyd[0].interface 2>/dev/null)" = "@loopback" ]; then
				uci -q delete ttyd.@ttyd[0].interface
				uci -q commit ttyd
			fi
			_upsert_deploy_rule "deploy_ttyd" "ttyd" "$domain" "$cp" "$kp" "/etc/init.d/ttyd restart"
			run_domain "$domain" "deploy_ttyd"
			;;
		headscale)
			uci -q get headscale.server >/dev/null 2>&1 || {
				log_err_msg "service_tls_enable: headscale.server UCI section not found"
				return 1
			}
			cp=$(uci -q get headscale.server.tls_cert_path 2>/dev/null || true)
			kp=$(uci -q get headscale.server.tls_key_path 2>/dev/null || true)
			cp=${cp:-/etc/ssl/headscale.crt}
			kp=${kp:-/etc/ssl/headscale.key}
			uci -q batch >/dev/null <<-EOF
				set headscale.server.tls_cert_path='${cp}'
				set headscale.server.tls_key_path='${kp}'
				commit headscale
			EOF
			_upsert_deploy_rule "deploy_headscale" "headscale" "$domain" "$cp" "$kp" "/etc/init.d/headscale reload"
			run_domain "$domain" "deploy_headscale"
			;;
		aria2)
			uci -q get aria2.main >/dev/null 2>&1 || {
				log_err_msg "service_tls_enable: aria2.main UCI section not found"
				return 1
			}
			cp=$(uci -q get aria2.main.rpc_certificate 2>/dev/null || true)
			kp=$(uci -q get aria2.main.rpc_private_key 2>/dev/null || true)
			cp=${cp:-/etc/ssl/aria2.crt}
			kp=${kp:-/etc/ssl/aria2.key}
			uci -q batch >/dev/null <<-EOF
				set aria2.main.rpc_secure='true'
				set aria2.main.rpc_certificate='${cp}'
				set aria2.main.rpc_private_key='${kp}'
				commit aria2
			EOF
			_upsert_deploy_rule "deploy_aria2" "aria2 RPC TLS" "$domain" "$cp" "$kp" "/etc/init.d/aria2 restart"
			run_domain "$domain" "deploy_aria2"
			;;
		*)
			log_err_msg "service_tls_enable: unsupported service '$svc'"
			return 1
			;;
	esac
}

auto_bind_web() {
	local domain="${1:-}"
	if ! validate_domain "$domain" || [ ! -f "$CERT_DIR/$domain.fullchain.crt" ] || [ ! -f "$CERT_DIR/$domain.key" ]; then
		return 0
	fi

	# Prefer whichever web server is actively running (fallback to enabled init script)
	local web=""
	if pidof nginx >/dev/null 2>&1; then
		web="nginx"
	elif pidof uhttpd >/dev/null 2>&1; then
		web="uhttpd"
	elif [ -x /etc/init.d/nginx ] && /etc/init.d/nginx enabled >/dev/null 2>&1; then
		web="nginx"
	elif [ -x /etc/init.d/uhttpd ] && /etc/init.d/uhttpd enabled >/dev/null 2>&1; then
		web="uhttpd"
	fi

	case "$web" in
		nginx)
			uci -q get nginx._lan >/dev/null 2>&1 || return 0
			local mgr cur_cert
			mgr=$(uci -q get nginx._lan.uci_manage_ssl 2>/dev/null || true)
			cur_cert=$(uci -q get nginx._lan.ssl_certificate 2>/dev/null || true)
			# Skip if already bound to this domain (run_domain handles renewals)
			if [ "$mgr" = "acme" ] && [ "$cur_cert" = "$CERT_DIR/$domain.fullchain.crt" ]; then
				return 0
			fi
			# Do not steal _lan if it is already bound to another existing ACME cert
			if [ "$mgr" = "acme" ] && [ -n "$cur_cert" ] && [ -f "$cur_cert" ]; then
				return 0
			fi
			log info "auto_bind_web: binding active luci-nginx (_lan) to $domain"
			nginx_bind "_lan" "$domain"
			;;
		uhttpd)
			uci -q get uhttpd.main >/dev/null 2>&1 || return 0
			local cur_dom cur_cert
			cur_dom=$(uci -q get cert.deploy_uhttpd_main.domain 2>/dev/null || true)
			cur_cert=$(uci -q get uhttpd.main.cert 2>/dev/null || true)
			# Skip if already bound to this domain (run_domain handles renewals)
			if [ "$cur_dom" = "$domain" ]; then
				return 0
			fi
			# Do not steal uhttpd.main if it is already bound to another existing ACME cert
			if [ -n "$cur_dom" ] && [ -f "$CERT_DIR/$cur_dom.fullchain.crt" ]; then
				return 0
			fi
			case "$cur_cert" in
				"$CERT_DIR"/*.crt)
					[ -f "$cur_cert" ] && return 0
					;;
			esac
			log info "auto_bind_web: binding active uhttpd (main) to $domain"
			uhttpd_bind "main" "$domain"
			;;
	esac
	return 0
}

case "${1:-}" in
	run_domain)
		run_domain "${2:-}" "${3:-}"
		;;
	auto_bind_web)
		auto_bind_web "${2:-}"
		;;
	nginx_bind)
		nginx_bind "${2:-}" "${3:-}"
		;;
	nginx_unbind)
		nginx_unbind "${2:-}"
		;;
	proxy_enable)
		proxy_enable "${2:-}" "${3:-}"
		;;
	uhttpd_bind)
		uhttpd_bind "${2:-}" "${3:-}"
		;;
	service_tls_enable)
		service_tls_enable "${2:-}" "${3:-}"
		;;
	*)
		log_err_msg "deploy: unknown action '${1:-}'"
		echo "Usage: $0 {run_domain [domain] [target]|auto_bind_web <domain>|nginx_bind <server> <domain>|nginx_unbind <server>|proxy_enable <svc> <domain>|uhttpd_bind <section> <domain>|service_tls_enable <svc> <domain>}" >&2
		exit 1
		;;
esac
