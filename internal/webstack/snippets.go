package webstack

import (
	"fmt"
	"regexp"
	"strings"
)

// RedisSocket is where PHP finds the account's Redis, seen from inside its container.
const RedisSocket = "/run/redis/redis.sock"

var reNotSlug = regexp.MustCompile(`[^a-z0-9]+`)

// SiteSlug turns a site's name into a short name for keys, letters, digits and _ only.
func SiteSlug(domain string) string {
	return strings.Trim(reNotSlug.ReplaceAllString(strings.ToLower(domain), "_"), "_")
}

// WordPressRedis is what goes into wp-config.php for the Redis Object Cache plugin.
func WordPressRedis(domain string) string {
	return fmt.Sprintf(`define('WP_REDIS_SCHEME', 'unix');
define('WP_REDIS_PATH', '%s');
define('WP_REDIS_PREFIX', 'wp_%s:');
define('WP_REDIS_DATABASE', 0);
define('WP_REDIS_TIMEOUT', 1);
define('WP_REDIS_READ_TIMEOUT', 1);
`, RedisSocket, SiteSlug(domain))
}

// DrupalRedis is what goes into sites/default/settings.php for the drupal/redis module.
func DrupalRedis(domain string) string {
	return fmt.Sprintf(`if (extension_loaded('redis') && file_exists('%[1]s')) {
  $settings['redis.connection']['interface'] = 'PhpRedis';
  $settings['redis.connection']['host'] = '%[1]s';
  $settings['redis.connection']['port'] = NULL;
  $settings['cache']['default'] = 'cache.backend.redis';
  $settings['cache_prefix'] = 'd11_%[2]s_';
  $settings['cache']['bins']['bootstrap'] = 'cache.backend.chainedfast';
  $settings['cache']['bins']['discovery'] = 'cache.backend.chainedfast';
  $settings['cache']['bins']['config'] = 'cache.backend.chainedfast';
}
`, RedisSocket, SiteSlug(domain))
}

// Examples of Nginx rules the panel offers. Tests check that they are accepted.
const (
	WordPressRules = `# Let browsers keep images, styles and scripts for a month.
location ~* \.(css|js|jpg|jpeg|png|gif|webp|svg|woff2)$ {
    expires 30d;
    add_header Cache-Control "public" always;
}

# Nobody needs these from outside.
location = /xmlrpc.php { deny all; }
location = /readme.html { return 404; }
`
	DrupalRules = `# Let browsers keep images, styles and scripts for a month.
location ~* \.(css|js|jpg|jpeg|png|gif|webp|svg|woff2)$ {
    expires 30d;
    add_header Cache-Control "public" always;
    try_files $uri /index.php?$args;
}

# Drupal's own files that aren't pages.
location ~* \.(engine|inc|install|module|profile|po|sh|sql|theme|twig|yml)$ { return 404; }
location = /core/install.php { return 404; }
`
)
