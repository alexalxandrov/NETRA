# Capture permissions on Kali / Debian

NETRA does not need root for its ordinary interface, database, offline file analysis, or export functions. Live capture depends on the system's packet-capture permissions.

On Debian-family systems, Wireshark commonly uses the wireshark group and the dumpcap helper. Review the local package configuration and security policy before enabling non-root capture. If your policy allows it, add only the intended account to the capture group, then sign out and back in.

Do not grant broad capabilities to the Python interpreter or the NETRA executable. Prefer the distribution-managed dumpcap permissions. If capture is unavailable, NETRA should report the permission error in its process console rather than silently escalating privileges.
