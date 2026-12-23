# Managed by panel-agent. Local edits are overwritten.
#
# One VCL for every account (ADR-033). Nginx ends TLS and says in X-UltraPanel-Account whose
# site a request is for. tenants.vcl, written by the agent, knows each account's web server,
# preset, lifetime, exceptions and purge token.
vcl 4.1;

import std;

acl ultrapanel_purgers {
	"127.0.0.1";
	"::1";
}

probe ultrapanel_origin {
	.request =
		"GET /__ultrapanel_healthz HTTP/1.1"
		"Host: ultrapanel.invalid"
		"Connection: close";
	.expected_response = 204;
	.interval = 5s;
	.timeout = 3s;
	.window = 5;
	.threshold = 2;
	.initial = 5;
}

backend origin_nginx {
	.host = "127.0.0.1";
	.port = "8081";
	.connect_timeout = 5s;
	.first_byte_timeout = 305s;
	.between_bytes_timeout = 60s;
	.max_connections = 1000;
	.probe = ultrapanel_origin;
}

backend origin_apache {
	.host = "127.0.0.1";
	.port = "8082";
	.connect_timeout = 5s;
	.first_byte_timeout = 305s;
	.between_bytes_timeout = 60s;
	.max_connections = 1000;
	.probe = ultrapanel_origin;
}

# Defines ultrapanel_route_account, ultrapanel_verify_purge_token and ultrapanel_account_ttl.
include "/etc/varnish/tenants.vcl";

# ── addresses and cookies

# Drops what only analytics scripts read, and sorts the rest, so that one page is one object.
sub ultrapanel_normalize_url {
	if (req.url ~ "\?") {
		set req.url = regsuball(req.url, "([?&])(utm_[^=&]*|fbclid|gclid|dclid|msclkid|mc_cid|mc_eid|_gl|_ga)(=[^&]*)?(?=&|$)", "\1");
		set req.url = regsuball(req.url, "&&+", "&");
		set req.url = regsub(req.url, "\?&+", "?");
		set req.url = regsub(req.url, "[?&]+$", "");
		set req.url = std.querysort(req.url);
	}
}

# Cookies for scripts in the browser only: no page looks different because of them.
sub ultrapanel_strip_analytics_cookies {
	if (req.http.Cookie) {
		set req.http.Cookie = ";" + req.http.Cookie;
		set req.http.Cookie = regsuball(req.http.Cookie, ";\s*(_ga|_ga_[^=;]*|_gid|_gat[^=;]*|_gcl_[^=;]*|__utm[a-z]+|_fbp|_fbc|_hj[^=;]*|_pk_[^=;]*|_clck|_clsk|_uet[^=;]*|__hs[^=;]*|hubspotutk|_mkto_trk|cookieyes-consent|CookieConsent|OptanonConsent|OptanonAlertBoxClosed|cmplz_[^=;]*|cookie_notice_accepted|moove_gdpr_popup)=[^;]*", "");
		set req.http.Cookie = regsub(req.http.Cookie, "^[;\s]+", "");
		if (req.http.Cookie == "") {
			unset req.http.Cookie;
		}
	}
}

# ── presets: each one either passes or drops the cookies that don't matter

sub ultrapanel_wordpress {
	if (req.url ~ "^/([^/?]+/)?(wp-admin|wp-json|cart|checkout|my-account|wc-api|addons)(/|\?|$)" ||
	    req.url ~ "^/([^/?]+/)?(wp-login|wp-cron|wp-signup|wp-activate|wp-comments-post|xmlrpc)\.php" ||
	    req.url ~ "[?&](preview|preview_id|s|add-to-cart|remove_item|wc-ajax|wc-api|rest_route|doing_wp_cron|replytocom|customize_changeset_uuid|customize_theme|elementor-preview)(=|&|$)") {
		return (pass);
	}
	call ultrapanel_static;
	if (req.http.Cookie ~ "(^|;\s*)(wordpress_logged_in_|wordpress_sec_|wp-postpass_|comment_author_|wp-resetpass-|woocommerce_items_in_cart|woocommerce_cart_hash|wp_woocommerce_session_|woocommerce_recently_viewed|tinv_wishlist|yith_wcwl_|edd_items_in_cart|edd_cart|PHPSESSID=)") {
		return (pass);
	}
	unset req.http.Cookie;
}

sub ultrapanel_drupal11 {
	if (req.url ~ "^(/[a-z]{2,3}(-[A-Za-z0-9]+)?)?/(admin|user|users|batch|flag|cart|checkout|jsonapi|oauth|graphql|node/add|system/files|system/ajax)(/|\?|$)" ||
	    req.url ~ "^(/[a-z]{2,3}(-[A-Za-z0-9]+)?)?/(node|taxonomy/term|media)/[0-9]+/(edit|delete)" ||
	    req.url ~ "^/(cron|update|install|status)\.php" ||
	    req.url ~ "^/cron/" ||
	    req.url ~ "^/core/(install|rebuild|authorize)\.php" ||
	    req.url ~ "^/sites/[^/]+/(files/)?private/" ||
	    req.url ~ "[?&](ajax_form|ajax_page_state|_wrapper_format|form_build_id|form_id|destination)(=|\[|&|$)") {
		return (pass);
	}
	if (req.url ~ "^/sites/[^/]+/files/") {
		unset req.http.Cookie;
	}
	call ultrapanel_static;
	if (req.http.Cookie ~ "(^|;\s*)(S?SESS[A-Za-z0-9]+|NO_CACHE)=") {
		return (pass);
	}
	unset req.http.Cookie;
}

# Files are the same for everyone.
sub ultrapanel_static {
	if (req.url ~ "(?i)^[^?]*\.(css|js|mjs|map|jpe?g|png|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|pdf|txt|xml|zip)(\?|$)") {
		unset req.http.Cookie;
	}
}

# ── requests

# Clears pages. The caller has shown the account's token. The account, host and address are
# matched as plain text; Varnish splits a ban at white space, so nothing that has any gets in.
sub ultrapanel_purge {
	if (req.http.Host ~ "\s" || req.url ~ "\s" || req.http.X-Ban-Host ~ "\s" || req.http.X-Ban-Url ~ "\s") {
		return (synth(400, "Bad request"));
	}
	if (req.method == "PURGE") {
		call ultrapanel_normalize_url;
		if (!std.ban("obj.http.X-Account == " + req.http.X-UltraPanel-Account +
		    " && obj.http.X-Host == " + req.http.Host + " && obj.http.X-Url == " + req.url)) {
			return (synth(400, "Bad request"));
		}
	} else if (req.http.X-Ban-Tags) {
		# Tags by spaces, commas or |. The names can't hold anything a pattern would act on.
		set req.http.X-Ban-Tags = regsuball(req.http.X-Ban-Tags, "[\s,|]+", "|");
		set req.http.X-Ban-Tags = regsuball(req.http.X-Ban-Tags, "^\||\|$", "");
		if (req.http.X-Ban-Tags !~ "^[A-Za-z0-9_:.-]+(\|[A-Za-z0-9_:.-]+)*$") {
			return (synth(400, "Bad cache tag"));
		}
		if (!std.ban("obj.http.X-Account == " + req.http.X-UltraPanel-Account +
		    " && obj.http.X-Cache-Tags ~ ,(" + req.http.X-Ban-Tags + "),")) {
			return (synth(400, "Bad request"));
		}
	} else if (req.http.X-Ban-Url) {
		if (!std.ban("obj.http.X-Account == " + req.http.X-UltraPanel-Account +
		    " && obj.http.X-Host == " + req.http.Host + " && obj.http.X-Url ~ " + req.http.X-Ban-Url)) {
			return (synth(400, "Bad pattern"));
		}
	} else if (req.http.X-Ban-Host) {
		if (!std.ban("obj.http.X-Account == " + req.http.X-UltraPanel-Account +
		    " && obj.http.X-Host == " + std.tolower(req.http.X-Ban-Host))) {
			return (synth(400, "Bad request"));
		}
	} else {
		if (!std.ban("obj.http.X-Account == " + req.http.X-UltraPanel-Account)) {
			return (synth(400, "Bad request"));
		}
	}
	return (synth(200, "Purged"));
}

sub vcl_recv {
	unset req.http.X-UltraPanel-Authorized;
	unset req.http.X-UltraPanel-Preset;
	# Overruled for every account below. Varnish refuses a VCL with a web server that nothing
	# names, which happens when no account uses one of them.
	set req.backend_hint = origin_apache;
	set req.backend_hint = origin_nginx;
	# The listener for tenants' own containers takes nothing but clearing.
	if (local.socket == "purge" && req.method != "PURGE" && req.method != "BAN") {
		return (synth(405, "Method not allowed"));
	}
	if (!req.http.X-UltraPanel-Account || req.http.X-UltraPanel-Account == "") {
		return (synth(400, "Bad request"));
	}
	set req.http.Host = regsub(std.tolower(req.http.Host), ":[0-9]+$", "");

	if (req.method == "PURGE" || req.method == "BAN") {
		if (client.ip !~ ultrapanel_purgers) {
			return (synth(403, "Forbidden"));
		}
		call ultrapanel_verify_purge_token;
		if (req.http.X-UltraPanel-Authorized != "yes") {
			return (synth(403, "Forbidden"));
		}
		call ultrapanel_purge;
	}
	unset req.http.X-UltraPanel-Purge;
	unset req.http.X-Ban-Tags;
	unset req.http.X-Ban-Url;
	unset req.http.X-Ban-Host;

	# Picks the account's web server; passes if its cache is off or one of its exceptions
	# applies; answers 404 if there is no such account.
	call ultrapanel_route_account;

	if (req.http.Upgrade ~ "(?i)websocket") {
		return (pipe);
	}
	if (req.method !~ "^(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|TRACE)$") {
		return (pipe);
	}
	if (req.method != "GET" && req.method != "HEAD") {
		return (pass);
	}
	if (req.http.Authorization) {
		return (pass);
	}

	call ultrapanel_strip_analytics_cookies;
	if (req.http.X-UltraPanel-Preset == "wordpress") {
		call ultrapanel_wordpress;
	} else if (req.http.X-UltraPanel-Preset == "drupal11") {
		call ultrapanel_drupal11;
	} else if (req.http.Cookie) {
		return (pass);
	}
	call ultrapanel_normalize_url;

	# A page past its time is still served for a moment while a new one is fetched, and for
	# hours while the web server is down. After that it is fetched like a page never seen.
	if (std.healthy(req.backend_hint)) {
		set req.grace = 10s;
	}
	return (hash);
}

sub vcl_hash {
	hash_data(req.http.X-UltraPanel-Account);
	hash_data(req.url);
	hash_data(req.http.Host);
	hash_data(req.http.X-Forwarded-Proto);
	return (lookup);
}

sub vcl_pipe {
	unset bereq.http.X-UltraPanel-Preset;
	if (req.http.Upgrade) {
		set bereq.http.Upgrade = req.http.Upgrade;
		set bereq.http.Connection = "Upgrade";
	} else {
		set bereq.http.Connection = "close";
	}
}

# ── answers from the web server

sub vcl_backend_fetch {
	unset bereq.http.X-UltraPanel-Preset;
	unset bereq.http.X-UltraPanel-Purge;
	unset bereq.http.X-UltraPanel-Authorized;
}

sub vcl_backend_response {
	# What clearing matches on. Always overwritten, so a site can't pose as another.
	set beresp.http.X-Account = bereq.http.X-UltraPanel-Account;
	set beresp.http.X-Host = bereq.http.Host;
	set beresp.http.X-Url = bereq.url;
	unset beresp.http.X-Cache-Tags;
	if (beresp.http.Cache-Tags) {
		set beresp.http.X-Cache-Tags = "," + regsuball(beresp.http.Cache-Tags, "[\s,|]+", ",") + ",";
	} else if (beresp.http.X-Drupal-Cache-Tags) {
		set beresp.http.X-Cache-Tags = "," + regsuball(beresp.http.X-Drupal-Cache-Tags, "[\s,|]+", ",") + ",";
	}
	set beresp.grace = 6h;
	set beresp.keep = 12h;

	if (beresp.status >= 500) {
		# Keep serving the page we have, rather than replacing it with an error.
		if (bereq.is_bgfetch) {
			return (abandon);
		}
		set beresp.uncacheable = true;
		set beresp.ttl = 1s;
		set beresp.grace = 0s;
		return (deliver);
	}
	# Files over 10 MB would push everyone's pages out of memory.
	if (std.integer(beresp.http.Content-Length, 0) > 10485760) {
		set beresp.do_stream = true;
		set beresp.uncacheable = true;
		set beresp.ttl = 120s;
		return (deliver);
	}
	if (beresp.http.Cache-Control ~ "(?i)(private|no-cache|no-store)" ||
	    beresp.http.Pragma ~ "(?i)no-cache" || beresp.http.Vary == "*") {
		set beresp.uncacheable = true;
		set beresp.ttl = 120s;
		return (deliver);
	}
	if (beresp.http.Set-Cookie) {
		if (!bereq.uncacheable &&
		    bereq.url ~ "(?i)^[^?]*\.(css|js|mjs|map|jpe?g|png|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|pdf)(\?|$)") {
			unset beresp.http.Set-Cookie;
		} else {
			set beresp.uncacheable = true;
			set beresp.ttl = 120s;
			return (deliver);
		}
	}
	# The account's own lifetime, where the site doesn't say.
	if (beresp.http.Cache-Control !~ "(?i)(max-age|s-maxage)\s*=" && !beresp.http.Expires &&
	    (beresp.status == 200 || beresp.status == 301 || beresp.status == 404)) {
		call ultrapanel_account_ttl;
	}
	if (beresp.status == 404 && beresp.ttl > 60s) {
		set beresp.ttl = 60s;
		set beresp.grace = 60s;
	}
	# Varnish's built-in rules follow.
}

sub vcl_deliver {
	if (obj.hits > 0) {
		set resp.http.X-Cache = "HIT";
	} else {
		set resp.http.X-Cache = "MISS";
	}
	unset resp.http.X-Account;
	unset resp.http.X-Host;
	unset resp.http.X-Url;
	unset resp.http.X-Cache-Tags;
	unset resp.http.Cache-Tags;
	unset resp.http.X-Drupal-Cache-Tags;
	unset resp.http.X-Drupal-Cache-Contexts;
	unset resp.http.X-Drupal-Cache-Max-Age;
	unset resp.http.X-Drupal-Cache;
	unset resp.http.X-Drupal-Dynamic-Cache;
	unset resp.http.X-Generator;
	unset resp.http.X-Varnish;
	unset resp.http.X-Powered-By;
	unset resp.http.Via;
	unset resp.http.Server;
	return (deliver);
}

sub vcl_synth {
	set resp.http.Content-Type = "text/plain; charset=utf-8";
	unset resp.http.Server;
	unset resp.http.X-Varnish;
	synthetic(resp.reason + {"
"});
	return (deliver);
}

sub vcl_backend_error {
	set beresp.http.Content-Type = "text/html; charset=utf-8";
	set beresp.http.Retry-After = "10";
	set beresp.ttl = 0s;
	synthetic({"<!doctype html>
<meta charset="utf-8">
<title>Site unavailable</title>
<h1>This site isn't answering</h1>
<p>Please try again in a little while.</p>
"});
	return (deliver);
}
