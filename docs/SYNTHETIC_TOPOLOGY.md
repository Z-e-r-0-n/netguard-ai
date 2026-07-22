# Synthetic multi-switch experiment

The reproducible demo is intentionally self-contained. It requires no college traffic
and uses only private or documentation-reserved IP address ranges.

## Topology

```text
                   +-------------------------+
                   | One NetFlow collector   |
                   | train / score / report  |
                   +------------+------------+
                                ^
              NetFlow/IPFIX from three exporters
               +----------------+----------------+
               |                |                |
       SW-ACCESS-A       SW-ACCESS-B       SW-ACCESS-C
       10.255.0.11       10.255.0.12       10.255.0.13
       domain 101        domain 102        domain 103
       VLAN 10           VLAN 20           VLAN 30
```

Each raw flow contains the exporter address, readable switch name, observation domain,
ingress and egress ifIndex, endpoint tuple, counters, timestamp, and experimental label.
Normal traffic is generated for the first 120 minutes and is used for training. The
chronologically later 60 minutes contain normal traffic plus three labelled scenarios:

| Scenario | Source | Observing switch | Behavior |
|---|---|---|---|
| Port scan | `10.20.20.250` | SW-ACCESS-B | Many ports and targets |
| Bulk exfiltration-like transfer | `10.20.10.17` | SW-ACCESS-A | Large sustained HTTPS flows |
| UDP flood-like traffic | `10.20.30.99` | SW-ACCESS-C | High-rate small DNS-like flows |

The labels describe the synthetic scenario and are not used to fit the Isolation Forest.
They are retained only for evaluation. Running `netguard-ai run-demo` regenerates every
data and result artifact from the fixed random seed.

## Interpretation

The switch attribution means "this exporter observed the flow on this ingress ifIndex."
It does not necessarily prove the endpoint is physically connected to that port: routed
traffic, trunks, link aggregation, virtual switching, asymmetric paths, and exporter
configuration affect the observation. An actual deployment should join ifIndex values
with authorized device inventory/SNMP interface descriptions and document the vantage
point of each exporter.
