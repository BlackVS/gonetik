# 2026-09-06 10:19:40 by RouterOS 7.24.2
# system id = REDACTED
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
/system logging action
set 3 remote=192.0.2.20
/ip address
add address=192.0.2.62/24 comment="mgmt static" interface=ether1 network=\
    192.0.2.0
/ip dns
set servers=1.1.1.1,9.9.9.9
/ip route
add comment="example default route" dst-address=0.0.0.0/0 \
    gateway=192.0.2.1
/ip service
set api-ssl certificate=api-ssl
/ip ssh
set forwarding-enabled=local
/system identity
set name=example-router-724
/system logging
add action=disk comment="gonetik: survive reboot" topics=critical
add action=disk comment="gonetik: survive reboot" topics=error
add action=remote comment="gonetik: ship off-box" topics=warning
/system ntp client
set enabled=yes
/system ntp client servers
add address=192.0.2.1
