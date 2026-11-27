# 70-feature compatibility checklist

The ordered feature names in `nids_sensor.py` were checked against `backend/models/metadata.json` from the supplied NIDS-Lab-Sensor-Integrated project: **70/70 names match in the same order**.

That is a schema check, not proof of numerical equivalence. This first Windows implementation calculates standard packet/flow statistics from packets visible to the host. The following areas require a PCAP parity test against the exact CICFlowMeter/exporter version used to create the model's training CSV:

- Forward/backward flow orientation and bidirectional packet assignment
- Flow duration and IAT units/definitions
- TCP header and segment-length definitions
- Active/idle timeout segmentation
- Initial TCP window semantics (SYN packet selection)
- Subflow and data-packet counters
- Handling of retransmissions, fragmented packets, IPv6, and incomplete flows

Until parity is established, treat the live model output as an experimental signal, not a calibrated production detection. The backend's saved scaler/PCA/RF pipeline is unchanged.
