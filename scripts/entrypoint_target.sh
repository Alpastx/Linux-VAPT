#!/usr/bin/env bash
# =============================================================================
# LinVAPT Vulnerable Target — Container Entrypoint
# Starts all services and keeps the container running.
# =============================================================================

set -e

echo "============================================================"
echo "  LinVAPT VULNERABLE TARGET — LAB ONLY"
echo "  WARNING: This container is intentionally insecure!"
echo "============================================================"
echo ""
echo "Services starting:"

# SSH daemon
echo "  [*] Starting sshd..."
/usr/sbin/sshd -D &
SSH_PID=$!

# FTP daemon
echo "  [*] Starting vsftpd..."
/usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &

# Nginx
echo "  [*] Starting nginx..."
nginx -g "daemon off;" &

# MariaDB — initialise if needed
echo "  [*] Starting MariaDB..."
if [ ! -d /var/lib/mysql/mysql ]; then
    mysql_install_db --user=mysql --datadir=/var/lib/mysql >/dev/null 2>&1 || true
fi
mysqld_safe --user=mysql &
sleep 3
# Remove root password (vulnerability)
mysql -u root -e "ALTER USER 'root'@'localhost' IDENTIFIED BY ''; FLUSH PRIVILEGES;" 2>/dev/null || \
mysql -u root -e "UPDATE mysql.user SET authentication_string='' WHERE User='root'; FLUSH PRIVILEGES;" 2>/dev/null || true

# Redis
echo "  [*] Starting Redis..."
redis-server /etc/redis/redis.conf &

echo ""
echo "  SSH  → port 22  (root:toor)"
echo "  FTP  → port 21  (anonymous enabled)"
echo "  HTTP → port 80"
echo "  HTTPS→ port 443 (weak TLS)"
echo "  MySQL→ port 3306 (no password)"
echo "  Redis→ port 6379 (no auth)"
echo ""
echo "  For LinVAPT remote scan:"
echo "    echo 'root@<this-ip>:toor' > targets.txt"
echo "    linvapt scan --all --remote targets.txt"
echo ""
echo "============================================================"

# Wait for SSH (main process)
wait $SSH_PID
