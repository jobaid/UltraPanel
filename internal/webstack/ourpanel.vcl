# Managed by panel-agent. Local edits are overwritten.
# One VCL for every site: OpenLiteSpeed proxies a cached site here, and Varnish fetches
# from that site's origin vhost on OpenLiteSpeed's loopback listener (ADR-029).
vcl 4.1;

import std;

backend default {
	.host = "127.0.0.1";
	.port = "8090";
	.connect_timeout = 5s;
	.first_byte_timeout = 300s;
	.between_bytes_timeout = 60s;
}

sub vcl_recv {
	# Clearing goes through the panel; visitors can't do it.
	if (req.method == "PURGE" || req.method == "BAN") {
		return (synth(405, "Method not allowed"));
	}
	set req.http.Host = regsub(std.tolower(req.http.Host), ":[0-9]+$", "");
	# Only HTTPS requests are proxied here.
	set req.http.X-Forwarded-Proto = "https";
	# Varnish has just added OpenLiteSpeed's address (loopback). The entry before it is the
	# visitor as OpenLiteSpeed saw them; anything earlier came from the visitor.
	set req.http.X-Forwarded-For = regsub(req.http.X-Forwarded-For, "^(.*,)?\s*([^,\s]+)\s*,[^,]*$", "\2");
	# Analytics cookies are only for scripts in the browser. Any other cookie skips the cache
	# (Varnish's built-in rule, which follows this one).
	if (req.http.Cookie) {
		set req.http.Cookie = ";" + req.http.Cookie;
		set req.http.Cookie = regsuball(req.http.Cookie, ";\s*(_ga|_ga_[A-Za-z0-9]+|_gid|_gat[A-Za-z0-9_]*|_gcl_au|_fbp|_fbc|_pk_id[^=]*|_pk_ses[^=]*)=[^;]*", "");
		set req.http.Cookie = regsub(req.http.Cookie, "^[;\s]+", "");
		if (req.http.Cookie == "") {
			unset req.http.Cookie;
		}
	}
}

sub vcl_backend_response {
	# What the agent's bans match on. Always overwritten, so a site can't pose as another.
	set beresp.http.X-Cache-Host = bereq.http.Host;
	# Files of 10 MB and more would push everyone's pages out of memory.
	if (beresp.http.Content-Length ~ "^[0-9]{8,}$") {
		set beresp.uncacheable = true;
		set beresp.ttl = 120s;
		return (deliver);
	}
}

sub vcl_deliver {
	unset resp.http.X-Cache-Host;
	if (obj.hits > 0) {
		set resp.http.X-Cache = "HIT";
	} else {
		set resp.http.X-Cache = "MISS";
	}
}
