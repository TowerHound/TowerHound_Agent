#!/bin/sh
# Prepares a throwaway virtual machine for the tests in internal/packages/sandbox_test.go and runs them. Never run this on
# a server that is in use: it adds users and opens services. Usage, as root: sandbox-test.sh PATH/sandbox.test [args]
set -eu
bin=$1
shift
getent group docker >/dev/null || groupadd docker
id site >/dev/null 2>&1 || useradd -m -G docker site
id neighbour >/dev/null 2>&1 || useradd -m neighbour
mkdir -p /home/site/app /var/lib/towerhound /run/mysqld /opt/sandbox-test
chown site: /home/site/app
chmod 700 /home/neighbour /var/lib/towerhound
echo secret >/home/neighbour/secret
echo secret >/var/lib/towerhound/secret
chown neighbour: /home/neighbour/secret
cat >/opt/sandbox-test/services.py <<'PY'
import grp, os, select, socket
def unix(path, gid, mode):
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(8)
    os.chown(path, 0, gid); os.chmod(path, mode)
    return s
socks = [unix("/run/docker.sock", grp.getgrnam("docker").gr_gid, 0o660), unix("/run/mysqld/mysqld.sock", 0, 0o777)]
for port in (3306, 6379):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", port)); s.listen(8); socks.append(s)
while True:
    for s in select.select(socks, [], [])[0]:
        s.accept()[0].close()
PY
systemctl is-active --quiet sandbox-test-services || systemd-run --quiet --collect --unit=sandbox-test-services python3 /opt/sandbox-test/services.py
sleep 1
install -m 755 "$bin" /opt/sandbox-test/sandbox.test
exec /opt/sandbox-test/sandbox.test -test.v -test.run Sandbox "$@"
