# 2026-09-03 19:17:33 by RouterOS 7.23.1
# system id = REDACTED
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/ip address
add address=192.0.2.61/24 comment="mgmt static" interface=ether1 network=\
    192.0.2.0
add address=198.51.100.1/24 comment="example segment 1" interface=ether2 network=\
    198.51.100.0
add address=203.0.113.1/24 comment="example segment 2" interface=ether3 network=\
    203.0.113.0
/ip route
add comment="example default route" dst-address=0.0.0.0/0 \
    gateway=192.0.2.1
/ip service
set api-ssl certificate=api-ssl
/ip ssh
set forwarding-enabled=local
/system identity
set name=example-router
