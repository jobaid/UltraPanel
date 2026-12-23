package nginxval

import (
	"reflect"
	"strings"
	"testing"
)

func TestRejected(t *testing.T) {
	cases := map[string]struct{ rules, want string }{
		// files and privileges
		"alias":          {`location /x { alias /etc/; }`, `"alias" isn't allowed`},
		"include":        {`include /etc/shadow;`, `"include" isn't allowed`},
		"root":           {`root /etc;`, `"root" isn't allowed`},
		"upper case":     {`location /x { ALIAS /etc/; }`, `"alias" isn't allowed`},
		"quoted name":    {`"include" /etc/shadow;`, "name of a rule"},
		"access_log":     {`access_log /srv/x;`, "panel sets the logs"},
		"load_module":    {`load_module x.so;`, "isn't allowed"},
		"body temp path": {`client_body_temp_path /x;`, "isn't allowed"},
		// where requests go
		"proxy_pass":   {`location /p { proxy_pass http://127.0.0.1:8080; }`, "panel decides where"},
		"fastcgi_pass": {`location /p { fastcgi_pass unix:/run/x.sock; }`, "panel decides where"},
		"auth_request": {`auth_request /x;`, "isn't allowed"},
		"mirror":       {`mirror /x;`, "isn't allowed"},
		"resolver":     {`resolver 1.1.1.1;`, "isn't allowed"},
		// code and load
		"if":         {`if ($uri) { return 200; }`, "isn't allowed"},
		"set":        {`set $x 1;`, "isn't allowed"},
		"map":        {`map $a $b { x y; }`, "isn't allowed"},
		"lua":        {`location /l { content_by_lua_block { x; } }`, "isn't allowed"},
		"ssi":        {`ssi on;`, "isn't allowed"},
		"sub_filter": {`sub_filter a b;`, "isn't allowed"},
		"limit zone": {`limit_req_zone $a zone=x:1m rate=1r/s;`, "isn't allowed"},
		"break out":  {`} server { listen 80; `, "Unexpected }"},

		"acme":               {`location ^~ /.well-known/acme-challenge/ { return 200 ok; }`, "acme-challenge itself"},
		"acme regex":         {`location ~ \.Well-Known { return 200 ok; }`, "acme-challenge itself"},
		"nested location":    {`location /a { location /a/b { return 403; } }`, "inside another"},
		"named location":     {`location @x { return 403; }`, "Named locations"},
		"modifier glued":     {`location ~\.x$ { return 403; }`, "space after"},
		"unknown modifier":   {`location ~~ /x { return 403; }`, "isn't a location modifier"},
		"location php":       {`location ~* /uploads/.*\.php$ { return 403; }`, "always handles PHP"},
		"location php group": {`location ~ \.(html|php)$ { return 403; }`, "always handles PHP"},
		"unquoted braces":    {`rewrite ^/a{2}$ /b last;`, "in quotes"},
		"location phtml":     {`location ^~ /a.phtml { etag on; }`, "exact location"},
		"php as a folder":    {`location ^~ /x.php/ { etag on; }`, "exact location"},
		"hidden file":        {`location = /.env { etag on; }`, "hidden file"},
		"long location":      {`location /` + strings.Repeat("a", 256) + ` { etag on; }`, "256 characters"},
		"same twice":         {"location /a { etag on; }\nlocation ^~ /a { etag off; }", "line 2: This location is already defined on line 1"},
		"root twice":         {"location = / { etag on; }\nlocation = / { etag off; }", "already defined"},
		"no block":           {`location /a;`, "needs a { }"},
		"needless block":     {`etag on { }`, "doesn't take"},

		"try_files escape":     {`try_files $uri /../../etc/passwd =404;`, "can't contain .."},
		"try_files named":      {`try_files $uri @app;`, "Named locations"},
		"try_files php source": {`location /a { try_files /wp-config.php =404; }`, "only be the last"},
		"try_files php var":    {`location /a { try_files $uri.php =404; }`, "only be the last"},
		"try_files dotfile":    {`try_files /.env =404;`, "hidden file"},
		"try_files var":        {`try_files $document_root$uri =404;`, "can't use $document_root"},
		"try_files args":       {`try_files $args =404;`, "can't use $args"},
		"try_files code":       {`try_files $uri =200;`, "can end with"},
		"try_files early code": {`try_files =404 $uri;`, "can end with"},
		"try_files one":        {`try_files $uri;`, "2 to 6 values"},
		"try_files seven":      {`try_files $uri /a /b /c /d /e /f;`, "2 to 6 values"},
		"try_files slashes":    {`try_files $uri //evil/x;`, "can't contain //"},
		"try_files backslash":  {`try_files $uri "/a\\..b";`, "can't contain"},
		"braced variable":      {`try_files "${uri}" =404;`, "isn't a variable"},
		"longer variable":      {`try_files $uri2 =404;`, "can't use $uri2"},

		"rewrite escape":     {`rewrite ^/a$ /../etc last;`, "can't contain .."},
		"rewrite CRLF":       {"rewrite ^/a$ \"/b\r\nSet-Cookie: x\" redirect;", "must end on the line"},
		"rewrite escaped":    {`rewrite ^/a$ "/b\r\nX: y" redirect;`, "control characters"},
		"rewrite break":      {`location /a { rewrite ^/a/(.*)$ /$1 break; }`, "break needs a fixed file"},
		"rewrite break php":  {`location /a { rewrite ^/a$ /config.php break; }`, "break needs a fixed file"},
		"rewrite flag":       {`rewrite ^/a$ /b now;`, "flag of a rewrite"},
		"rewrite relative":   {`rewrite ^/(.*)$ $1 last;`, "must start with /"},
		"rewrite scheme":     {`rewrite ^/a$ httpx://b redirect;`, "http://"},
		"rewrite other host": {`rewrite ^/a$ //evil.example redirect;`, "http://"},
		"rewrite no flag":    {`location /a { rewrite ^/a$ /b; }`, "end a rewrite with last"},

		"return code":     {`return 206;`, "one of these codes"},
		"return url only": {`return https://x.example/;`, "one of these codes"},
		"return no url":   {`return 301;`, "needs the address"},
		"return uri":      {`return 301 https://x.example$uri;`, "can't use $uri"},
		"return capture":  {`location ~ ^/a(.*)$ { return 301 https://x.example/$1; }`, "can't use $1"},
		"return script":   {`return 302 javascript:alert(1);`, "http://"},
		"return long":     {`return 200 ` + strings.Repeat("a", 513) + `;`, "512 characters"},

		"header CRLF":        {"add_header X-A \"a\r\nSet-Cookie: b=1\";", "must end on the line"},
		"header bare CR":     {"add_header X-A \"a\rb\";", "Control characters"},
		"header escaped":     {`add_header X-A "a\r\nSet-Cookie: b";`, "control characters"},
		"header cookie":      {`add_header Set-Cookie "admin=1";`, "can't set the Set-Cookie"},
		"header length":      {`add_header content-length 1;`, "can't set"},
		"header internal":    {`add_header X-UltraPanel-Account x;`, "can't set"},
		"header accel":       {`add_header X-Accel-Redirect /x;`, "can't set"},
		"header name":        {`add_header "X A" 1;`, "A header name"},
		"header uri":         {`add_header X-A $uri;`, "can't use $uri"},
		"header third":       {`add_header X-A 1 sometimes;`, "only be always"},
		"header long":        {`add_header X-A ` + strings.Repeat("a", 1025) + `;`, "1024 characters"},
		"header long name":   {`add_header ` + strings.Repeat("a", 65) + ` 1;`, "64 at most"},
		"header not english": {`add_header X-A "é";`, "plain text"},

		"body zero":      {`client_max_body_size 0;`, "0 and g"},
		"body gigabytes": {`client_max_body_size 1g;`, "0 and g"},
		"body over":      {`client_max_body_size 129m;`, "128m at most"},
		"body negative":  {`client_max_body_size -1;`, "0 and g"},
		"body twice":     {"client_max_body_size 1m;\nclient_max_body_size 2m;", "already set on line 1"},

		"regex nested":      {`location ~* (a+)+$ { return 403; }`, "repetition inside"},
		"regex nested 2":    {`location ~ "^/(a{1,20}){1,20}x" { return 403; }`, "repetition inside"},
		"regex alternation": {`location ~ ^/(a|aa)+$ { return 403; }`, "alternatives"},
		"regex lookahead":   {`location ~ ^/(?!admin) { return 403; }`, "lookaround"},
		"regex lookbehind":  {`location ~ (?<=a)b { return 403; }`, "lookaround"},
		"regex backref":     {`location ~ ^/(a)\1 { return 403; }`, "backreferences"},
		"regex named":       {`location ~ ^/(?P<uri>a) { return 403; }`, "names"},
		"regex invalid":     {`location ~ ^/(a { return 403; }`, "invalid"},
		"regex long":        {`rewrite ` + strings.Repeat("a", 257) + ` /x last;`, "too long"},
		"regex many":        {strings.Repeat("rewrite ^/a$ /b last;\n", 21), "line 21: Too many regular"},

		"limit_except server":  {`limit_except GET { deny all; }`, "inside a location"},
		"limit_except method":  {`location /a { limit_except TRACE { deny all; } }`, "these methods"},
		"limit_except content": {`location /a { limit_except GET { return 403; } }`, "Only allow and deny"},
		"limit_except empty":   {`location /a { limit_except GET { } }`, "needs allow or deny"},
		"address":              {`allow 10.0.0.300;`, "takes an IP address"},
		"address range":        {`allow 10.0.0.0/33;`, "takes an IP address"},
		"address unix":         {`allow unix:;`, "takes an IP address"},
		"address zone":         {`allow fe80::1%eth0;`, "form of address"},
		"expires long":         {`expires 366d;`, "30s to 365d"},
		"expires short":        {`expires 29s;`, "30s to 365d"},
		"expires negative":     {`expires -1;`, "30s to 365d"},
		"index path":           {`index ../x.html;`, "simple file names"},
		"index hidden":         {`index .env;`, "simple file names"},
		"index six":            {`index a b c d e f;`, "1 to 5 values"},
		"error page elsewhere": {`error_page 404 https://x.example/;`, "path on this site"},
		"error page code":      {`error_page 200 /x;`, "400 to 599"},
		"error page change":    {`error_page 404 =200 /x;`, "400 to 599"},
		"on or off":            {`gzip maybe;`, "either on or off"},

		// the text itself
		"NUL":               {"etag on;\x00", "Control characters"},
		"escape character":  {"etag on;\n\x1b", "line 2: Control characters"},
		"C1 control":        {"# \u0085", "Control characters"},
		"not UTF-8":         {"# \xff", "UTF-8"},
		"open quote":        {"etag on;\nadd_header X-A \"abc;", "line 2: This quoted value never ends"},
		"quote over lines":  {"add_header X-A \"a\nb\";", "must end on the line"},
		"escaped newline":   {"add_header X-A a\\\nb;", "backslash can't end"},
		"open block":        {"location /a {\netag on;", "line 1: This { is never closed"},
		"extra brace":       {`etag on; }`, "Unexpected }"},
		"no semicolon":      {`etag on`, "doesn't end with"},
		"no semicolon in":   {`location /a { etag on }`, "doesn't end with"},
		"quote inside":      {`add_header X-A a"b";`, "Unexpected quote"},
		"after quote":       {`add_header X-A "a"b;`, "space after the closing"},
		"empty rule":        {`;`, "Unexpected ;"},
		"only block":        {`{ etag on; }`, "Unexpected {"},
		"too deep":          {`location /a { limit_except GET { x { y; } } }`, "nested too deeply"},
		"too many rules":    {strings.Repeat("deny all;\n", 101), "line 101: Too many rules"},
		"too many values":   {`error_page` + strings.Repeat(" 404", 17) + `;`, "too many values"},
		"too long":          {"#" + strings.Repeat("a", MaxBytes), "too long"},
		"comment hides end": {"location /a { # }", "never closed"},
	}
	for name, c := range cases {
		out, err := ValidateAndRender(c.rules, Policy{})
		if err == nil {
			t.Errorf("%s: accepted as\n%s", name, out)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q lacks %q", name, err, c.want)
		}
	}
	if _, err := ValidateAndRender("client_max_body_size 20m;", Policy{MaxBodyBytes: 10 << 20}); err == nil {
		t.Error("over the plan's upload size")
	}
}

const wordpress = `
# Uploads
client_max_body_size 64m;   # comment ; with { signs
Index index.php   index.html;

location ~* \.(?:css|js|jpe?g|png|woff2)$ {
	expires 30d;
	add_header Cache-Control "public" always;
	add_header X-Note 'say "hi"; # {ok}';
}
location = /xmlrpc.php { deny all; }
location ~ "^/[0-9]{4}/$" {
  try_files $uri
            $uri/
            /index.php?$args;
}
location /wp-admin/ {
	allow 203.0.113.0/24;
	allow 2001:db8::/32;
	deny all;
	limit_except GET POST { deny all; }
}
rewrite ^/old/(.*)$ /new/$1 permanent;
rewrite ^/feed\.xml$ /index.php?feed=rss2&x=$1 last;
error_page 403 404 /errors/404.html;
location = /go { return 302 https://$host/there$is_args$args; }
location = /empty { return 200 ""; }
`

const wordpressOut = `client_max_body_size 64m;
index index.php index.html;
location ~* \.(?:css|js|jpe?g|png|woff2)$ {
    expires 30d;
    add_header Cache-Control public always;
    add_header X-Note "say \"hi\"; # {ok}";
}
location = /xmlrpc.php {
    deny all;
}
location ~ "^/[0-9]{4}/$" {
    try_files $uri $uri/ /index.php?$args;
}
location /wp-admin/ {
    allow 203.0.113.0/24;
    allow 2001:db8::/32;
    deny all;
    limit_except GET POST {
        deny all;
    }
}
rewrite ^/old/(.*)$ /new/$1 permanent;
rewrite ^/feed\.xml$ /index.php?feed=rss2&x=$1 last;
error_page 403 404 /errors/404.html;
location = /go {
    return 302 https://$host/there$is_args$args;
}
location = /empty {
    return 200 "";
}
`

func TestAccepted(t *testing.T) {
	for name, in := range map[string]string{"typed": wordpress, "Windows line ends": strings.ReplaceAll(wordpress, "\n", "\r\n"), "rendered again": wordpressOut} {
		out, err := ValidateAndRender(in, Policy{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out != wordpressOut {
			t.Errorf("%s:\n%s", name, out)
		}
	}
	for _, ok := range []string{"", "# only a comment", "autoindex off;gzip on;etag on;", "expires 1y;", "expires max;",
		`rewrite "^/a/(\d{2,4})/([^/]+)/?$" /b/$1/$2 last;`, `location ~ ^/(phpinfo-docs|php-tips)/ { etag on; }`, `location / { try_files $uri $uri/ /index.php$is_args$args; }`,
		`location ~ ^/sites/.*/private/ { return 403; }`, `location /a { rewrite ^/a$ /b.html break; }`,
		`return 301 https://www.example.com$request_uri;`, `location = /install.php { return 404; }`,
		`location ~* "^/(index|home)?$" { return 200 "ünï"; }`,
	} {
		if _, err := ValidateAndRender(ok, Policy{}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

// Whatever is rendered must read back as the same rules.
func TestRoundTrip(t *testing.T) {
	for _, a := range []string{"", "a", `a b`, `\.x$`, `\\.x`, `"`, `'`, `\"`, `a\`, `\\`, `a;b`, `{`, `}`, `#x`, `x{2,3}`, `\d\w`, `\t`, `\\t`, `c:\new`, `é`, "$uri", `(a|b)`} {
		n := []*Node{{Line: 1, Name: "x", Args: []string{a, "end"}}}
		out := (&Config{nodes: n}).Render(0, nil)
		back, err := parse(out)
		if err != nil || !reflect.DeepEqual(back, n) {
			t.Errorf("%q was written as %s and read back as %+v (%v)", a, out, back, err)
		}
	}
}

func TestEveryErrorHasItsLine(t *testing.T) {
	_, err := Validate("etag on;\nroot /etc;\nlocation /a {\n  alias /etc;\n  expires 5s;\n}\n", Policy{})
	errs, ok := err.(Errors)
	if !ok || len(errs) != 3 || errs[0].Line != 2 || errs[1].Line != 4 || errs[2].Line != 5 {
		t.Fatalf("%v", err)
	}
}

func TestPanelLines(t *testing.T) {
	c, err := Validate("location ^~ /a { expires 1h; }\nlocation / { etag on; }\nindex x.html;\nlocation = /b { allow 10.0.0.1; deny all; }", Policy{})
	if err != nil {
		t.Fatal(err)
	}
	out := c.Render(1, func(l Location) []string {
		if l.Modifier == "^~" && l.Path == "/a" && l.Has("expires") && !l.Has("etag") {
			return []string{"# panel"}
		}
		return nil
	})
	if !strings.HasPrefix(out, "    location ^~ /a {\n        expires 1h;\n        # panel\n    }\n    location / {\n        etag on;\n    }\n") {
		t.Errorf("rendered:\n%s", out)
	}
	if !c.Has("index") || c.Has("expires") || !c.HasLocation("/") || c.HasLocation("/b") || !c.LimitsByAddress() {
		t.Error("questions about the rules")
	}
	if c, _ := Validate("deny all;", Policy{}); c.LimitsByAddress() {
		t.Error("deny alone lets nobody in, so there is nothing to cache")
	}
}

func FuzzValidateAndRender(f *testing.F) {
	f.Add(wordpress)
	f.Add(`location ~ "\\.x{2}" { return 200 "a\"b"; }`)
	f.Fuzz(func(t *testing.T, raw string) {
		out, err := ValidateAndRender(raw, Policy{})
		if err != nil {
			return
		}
		again, err := ValidateAndRender(out, Policy{})
		if err != nil || again != out {
			t.Fatalf("not stable: %v\n%q\n%q\n%q", err, raw, out, again)
		}
	})
}
