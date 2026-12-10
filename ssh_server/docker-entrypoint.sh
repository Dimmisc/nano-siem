#!/bin/sh
set -eu

: "${SSH_USER_PASSWORD:?SSH_USER_PASSWORD must be set}"

if ! id test_user >/dev/null 2>&1; then
    useradd --create-home --shell /bin/sh test_user
fi

printf 'test_user:%s\n' "$SSH_USER_PASSWORD" | chpasswd
ssh-keygen -A
install -d -m u=rwx,go=rx /var/log/ssh
touch /var/log/ssh/auth.log
chmod u=rw,go=r /var/log/ssh/auth.log

exec /usr/sbin/sshd "$@"
