#!/bin/sh
# Three sites of the user "site" for TestSandboxUpdates and TestSandboxKilled, on nginx (port 80) and Apache (port 8080) with
# PHP-FPM 8.2. For a throwaway virtual machine only. It needs nginx, apache2, php8.2-fpm and Composer in /opt/composer.phar.
set -eu
web=/home/site/web
mkdir -p "$web/ci3 root 100%" "$web/ci4/public" "$web/laravel12/public" "$web/laravel12/bootstrap/cache" "$web/laravel12/routes"
cd "$web/laravel12"
mkdir -p storage/framework/views storage/framework/sessions storage/framework/cache/data storage/logs app
cat >bootstrap/app.php <<'P'
<?php
return Illuminate\Foundation\Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')->withMiddleware(function () {})->withExceptions(function () {})->create();
P
cat >routes/web.php <<'P'
<?php
use Illuminate\Support\Facades\Route;
Route::get('/', fn () => 'laravel '.app()->version().' '.Illuminate\Support\Str::ucsplit('FooBar')[0]);
P
cat >public/index.php <<'P'
<?php
define('LARAVEL_START', microtime(true));
require __DIR__.'/../vendor/autoload.php';
(require_once __DIR__.'/../bootstrap/app.php')->handleRequest(Illuminate\Http\Request::capture());
P
printf 'APP_KEY=base64:%s\nSESSION_DRIVER=file\nCACHE_STORE=file\nAPP_DEBUG=false\n' "$(head -c 32 /dev/urandom | base64)" >.env
echo '<?php require __DIR__."/../vendor/autoload.php"; echo "ci4 ".CodeIgniter\CodeIgniter::CI_VERSION;' >"$web/ci4/public/index.php"
cd "$web/ci3 root 100%"
if [ ! -f composer.json ]; then
  printf '{"require":{"codeigniter/framework":"3.1.*","monolog/monolog":"^2.0"},"autoload":{"classmap":["application/libraries"]},"config":{"optimize-autoloader":true}}\n' >composer.json
  mkdir -p application/libraries
  echo '<?php class Shop_cart { const NAME = "cart"; }' >application/libraries/Shop_cart.php
  echo '<?php require "vendor/autoload.php"; echo "ci3 ", Composer\InstalledVersions::getPrettyVersion("monolog/monolog"), " ", Monolog\Logger::INFO, " ", Shop_cart::NAME, " ", filesize("vendor/codeigniter/framework/index.php");' >index.php
  chown -R site: "$web"
  runuser -u site -- env HOME=/home/site COMPOSER_NO_AUDIT=1 COMPOSER_POLICY=0 COMPOSER_NO_SECURITY_BLOCKING=1 php8.2 /opt/composer.phar update --no-install -q \
    --no-interaction --with codeigniter/framework:3.1.9 --with monolog/monolog:2.2.0
fi
chown -R site: "$web"
chmod 755 /home/site "$web"
cat >/etc/php/8.2/fpm/pool.d/site.conf <<'P'
[site]
user = site
group = site
listen = /run/php/site.sock
listen.owner = www-data
pm = static
pm.max_children = 2
P
if [ "${1:-}" = without-mb_split ]; then
  echo 'php_admin_value[disable_functions] = mb_split' >>/etc/php/8.2/fpm/pool.d/site.conf
fi
rm -f /etc/nginx/sites-enabled/* /etc/apache2/sites-enabled/*
echo 'Listen 8080' >/etc/apache2/ports.conf
for s in "ci3 $web/ci3 root 100%" "ci4 $web/ci4/public" "laravel $web/laravel12/public"; do
  name=${s%% *} root=${s#* }
  cat >"/etc/nginx/sites-enabled/$name" <<N
server { listen 80; server_name $name.test; root "$root"; index index.php;
  location / { try_files \$uri \$uri/ /index.php?\$query_string; }
  location ~ \.php\$ { include fastcgi_params; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; fastcgi_pass unix:/run/php/site.sock; } }
N
  cat >"/etc/apache2/sites-enabled/$name.conf" <<A
<VirtualHost *:8080>
  ServerName $name.test
  DocumentRoot "$(echo "$root" | sed 's/%/%%/g; s/%%/%/g')"
  DirectoryIndex index.php
  <Directory "/home/site/web">
    AllowOverride All
    Require all granted
  </Directory>
  <FilesMatch "\.php\$">
    SetHandler "proxy:unix:/run/php/site.sock|fcgi://localhost"
  </FilesMatch>
</VirtualHost>
A
done
a2enmod -q proxy_fcgi setenvif >/dev/null
systemctl restart php8.2-fpm nginx apache2
