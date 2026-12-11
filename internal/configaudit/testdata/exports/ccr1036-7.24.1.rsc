# 2026-09-03 14:22:55 by RouterOS 7.24.1
# software id = REDACTED
#
# model = CCR1036-8G-2S+
# serial number = REDACTED
/interface lte apn
set [ find default=yes ] ip-type=ipv4 use-network-apn=no
/ip smb users
set [ find default=yes ] disabled=yes
/port
set 0 baud-rate=auto
set 1 baud-rate=auto
/routing bgp template
set default as=65530 disabled=no name=default output.network=bgp-networks
/routing ospf instance
add disabled=no name=default-v2
/routing ospf area
add disabled=yes instance=default-v2 name=backbone-v2
/ip firewall connection tracking
set udp-timeout=10s
/ip settings
set max-neighbor-entries=8192
/ipv6 settings
set disable-ipv6=yes max-neighbor-entries=8192 soft-max-neighbor-entries=8191
/interface ovpn-server server
add auth=sha1,md5 mac-address=02:00:00:00:00:01 name=ovpn-server1
/ip dhcp-client
add interface=ether8 name=client1
/ip hotspot profile
set [ find default=yes ] html-directory=hotspot
/ip ipsec profile
set [ find default=yes ] dpd-interval=2m dpd-maximum-failures=5
/ip service
set ftp disabled=yes
set telnet disabled=yes
set www disabled=yes
set api disabled=yes
/ip smb shares
set [ find default=yes ] directory=/pub
/routing bfd configuration
add disabled=no interfaces=all min-rx=200ms min-tx=200ms multiplier=5
/system clock
set time-zone-name=Europe/Kyiv
/system logging
add action=disk comment="gonetik: survive reboot" topics=critical
add action=disk comment="gonetik: survive reboot" topics=error
add action=disk comment="gonetik: survive reboot" topics=warning
