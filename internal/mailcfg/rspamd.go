package mailcfg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// ValkeySocket is where Valkey listens: no TCP at all (ADR-012).
const ValkeySocket = "/run/valkey/valkey.sock"

// RenderValkey is valkey.conf: Unix socket only, protected mode, dangerous commands
// renamed away, an ACL file, evictions limited to keys with a TTL so Bayes data stays.
func RenderValkey(aclFile string, maxMemoryMB int) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent (ADR-012). Changes here are lost.
port 0
unixsocket %s
unixsocketperm 770
protected-mode yes
aclfile %s
maxmemory %dmb
maxmemory-policy volatile-lru
save 900 1
save 300 100
appendonly no
dir /var/lib/valkey
rename-command CONFIG ""
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command DEBUG ""
rename-command MODULE ""
`, ValkeySocket, aclFile, maxMemoryMB))
}

// RenderValkeyACL turns the default user off and lets "rspamd" in with the password,
// stored as its SHA-256 (the file holds no password).
func RenderValkeyACL(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte("user default off\nuser rspamd on #" + hex.EncodeToString(sum[:]) + " ~* &* +@all -@admin\n")
}

// RenderRspamdRedis is Rspamd's local.d/redis.conf.
func RenderRspamdRedis(password string) []byte {
	return []byte(fmt.Sprintf("# Written by panel-agent (ADR-012). Changes here are lost.\nservers = %q;\nusername = \"rspamd\";\npassword = %q;\n",
		ValkeySocket, password))
}

// RenderDKIMSigning is Rspamd's local.d/dkim_signing.conf: sign mail from signed-in
// mailboxes with the key the agent made, only for domains in the selector map.
func RenderDKIMSigning(dkimDir, selectorMap string) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
path = "%s/$domain.$selector.key";
selector_map = %q;
try_fallback = false;
sign_authenticated = true;
sign_local = true;
use_domain = "header";
allow_username_mismatch = false;
`, dkimDir, selectorMap))
}

// RenderSelectors is the selector map: "domain selector" per signing domain.
func RenderSelectors(selectors map[string]string) []byte {
	ls := make([]string, 0, len(selectors))
	for d, s := range selectors {
		ls = append(ls, d+" "+s)
	}
	return lines(ls)
}

// RenderRatelimit is Rspamd's local.d/ratelimit.conf: one bucket per signed-in mailbox,
// "cap / 1h". Mailboxes are grouped by cap (each plan has one), and a rate applies only
// to the mailboxes listed in its selector; mail without a sign-in has no user and is
// never counted, so mail claiming to be from a domain can't use up its mailboxes' cap.
func RenderRatelimit(caps map[string]int) []byte {
	groups := map[int][]string{}
	for addr, n := range caps {
		if n > 0 {
			groups[n] = append(groups[n], addr)
		}
	}
	keys := make([]int, 0, len(groups))
	for n := range groups {
		keys = append(keys, n)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("# Written by panel-agent. Changes here are lost.\nrates {\n")
	for _, n := range keys {
		addrs := groups[n]
		slices.Sort(addrs)
		fmt.Fprintf(&b, "  ultrapanel_%d = {\n    selector = \"user.lower.in('%s')\";\n    bucket = { burst = %d; rate = \"%d / 1h\"; };\n  }\n",
			n, strings.Join(addrs, "','"), n, n)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}
