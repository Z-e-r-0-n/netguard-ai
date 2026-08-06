# Multi-exporter deployment

## Objective

Retain enough context to identify which authorized switch observed a flow and, where the
device supports it, the ingress and egress SNMP ifIndex. Adding exporters does not by
itself make the model topology-aware; inventory mapping supplies the operational context.

## Information required for each switch

Record these before changing configuration:

- vendor, model, software version, and management address;
- current running configuration and a rollback copy;
- NetFlow/Flexible NetFlow/sFlow capability and supported record fields;
- intended collector address and UDP port;
- stable exporter source interface/address;
- interfaces or VLANs where monitoring is authorized;
- sampling setting, if any;
- device name, site, role, uplink, VLAN, and ifIndex/interface mapping.

Do not paste a configuration written for one Cisco IOS family into a different Cisco or
D-Link platform. Syntax and flow-monitor capabilities vary materially.

## Collector designs

### Shared port

All exporters send to UDP 2055. `nfcapd` retains exporter addresses in the records, and
NetGuard groups them independently. This is simple and uses one NfSen source, but the
classic NfSen source graph combines all exporters.

### One port per NfSen source

Assign an authorized switch a distinct collector port and add a named entry to NfSen's
`%sources`. This provides separate NfSen source graphs and directories. NetGuard can read
several source directories with `nfdump -M` or analyze each source range separately.

Every configured UDP port must be allowed only from the expected management network and
exporters. NetFlow v9 has no built-in confidentiality or strong authentication; keep it
inside the protected management network.

## Inventory enrichment

Copy `examples/switch_inventory.csv` to a protected, environment-specific location and
populate it from authorized inventory/LibreNMS data. General exporter rows provide switch
defaults, while rows with observation domain and input ifIndex override interface context.

Matching precedence is:

```text
exporter default
    -> exporter + observation domain
    -> exporter + ingress ifIndex
    -> exporter + observation domain + ingress ifIndex
```

Supported context includes switch name, site, device role, interface name/description,
VLAN, neighbor, and criticality. These fields enrich reports; they are not model features.

## Safe rollout sequence

1. Back up current device and NfSen configurations.
2. Add one exporter during an approved change window.
3. Confirm the expected source address/port with `ss` and a short packet capture if
   authorized.
4. Wait for a closed five-minute file and inspect it with `nfdump -r ... -o ndjson`.
5. Verify exporter ID, observation domain, byte/packet counters, timestamps, and ifIndex.
6. Add and test its inventory mapping.
7. Measure collector CPU, memory, disk growth, packet loss, and switch export overhead.
8. Repeat for the next switch only after the first source is stable.

When adding or changing NfSen sources, edit its reviewed configuration and run
`sudo /data/nfsen/bin/nfsen reconfig`. NfSen warns that removing a source during reconfig
deletes that source's flow data, so source removal requires a backup and explicit review.

## Validation criteria

A switch is successfully onboarded only when:

- completed captures continue arriving across several rotations;
- the exporter identity is distinct and stable;
- counters and timestamps are plausible;
- interface fields are either correctly mapped or explicitly unavailable;
- NfSen remains healthy;
- NetGuard reports the switch separately; and
- rollback has been tested or documented.
