# ids_portscan
A simple IDS that catches port scans, not advanced and only uses a simple detection method but still works
(Was created with the assistance of Claude AI)

Make sure that the python module Scapy is installed (pip install scapy), use a recent version
For Windows, install Npcap so Scapy can properly capture and read packets, (run terminal as Administrator)
For Linux, run the code with 'Sudo'

To test the detection, initiate a portscan from a second device into the network while the code 'ids_portscan.py' is running.

If a second device is unavailable, temporarily comment out lines 245 - 246 then run a scan from the host machine while the code is running.

Code Usage

python ids_portscan.py <interface>

<interface> can be used in shorthand. e.g. the first word (which is "Wi-Fi") in the following interface "Wi-Fi Realtek 8922AE WiFi 7 PCI-E NIC interface" can be used without needing to type out the entire interface, but for interfaces such as "Local Area Connection* 8  WAN Miniport (Network Monitor)" | "Local Area Connection* 7  WAN Miniport (IPv6)" | "Local Area Connection* 6  WAN Miniport (IP)", it is recommended to use the most details possible or the full interface name so that the proper interface is used. (For example, "Local Area Connection* 8  WAN Miniport (Network Monitor)" could be selected like python ids_portscan.py 'Local Area Connection* 8')

In order for this code to detect network traffic, it has to be run on a device or interface that either sits in-line of the network traffic, can use Wi-Fi monitor mode, or on a gateway such as a Linux router or a firewall.
