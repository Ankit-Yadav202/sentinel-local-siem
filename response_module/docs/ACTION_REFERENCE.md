# Complete action reference

All 34 actions have typed validation, manual submission, policy checks, audit records, and simulation workflows. External actions require administrator approval. This table states the actual live scope, not a claim that every operating system supports every action.

`target` is supplied separately from `parameters`. For actions without a target, omit `--target` and use JSON null in the Python/model contract. Supply exactly the listed parameter keys; unused keys are rejected.

| Code | Action | Target entity | Required parameter keys | Reversible | Live implementation/scope |
|---|---|---|---|---|---|
| NET-01 | Block IP | ip | {} | Yes | Linux nftables: block source/destination traffic through this host |
| NET-02 | Unblock IP | ip | {} | Yes | Linux nftables: remove only this module's IP controls |
| NET-03 | Block domain | domain | {} | Yes | Required plugin: DNS/web gateway domain enforcement |
| NET-04 | Block URL | url | {} | Yes | Required plugin: URL-capable proxy/web-filter enforcement |
| NET-05 | Block port | port | protocol | Yes | Linux nftables: destination port, selected TCP/UDP protocol |
| NET-06 | Rate-limit IP | ip | packets_per_second | Yes | Linux nftables: per-rule packet rate; burst equals configured pps |
| NET-07 | Isolate host/network endpoint | host_id | {} | Yes | Required plugin: gateway/endpoint host isolation |
| NET-08 | Add IP to IOC blacklist | ip | {} | No | Local IOC table with blacklist flag; no implicit firewall enforcement |
| IAM-01 | Lock user | username | {} | Yes | Local Windows/Linux OS account lock |
| IAM-02 | Unlock user | username | {} | Yes | Local Windows/Linux OS account unlock |
| IAM-03 | Force logout | username | {} | No | Linux local sessions; Windows connector unavailable by design |
| IAM-04 | Revoke session/token | session_id | {} | No | Target-specific connector required; generic OS sessions are not guessed |
| IAM-05 | Disable user | username | {} | Yes | Local Windows/Linux OS account disable |
| IAM-06 | Force password reset | username | {} | No | Local Windows/Linux OS password-expiry control |
| IAM-07 | Remove privilege/role | username | role | Yes | Remove one exact local Linux group / Windows local group membership |
| IAM-08 | Revoke API key | api_key_id | {} | No | Target-specific application connector required |
| END-01 | Kill suspicious process | pid | process_start | No | Local Linux PID-bound SIGTERM; fixed Windows PowerShell adapter |
| END-02 | Quarantine file | file_path | sha256 | Yes | Local Linux trusted quarantine; Windows requires a reviewed connector |
| END-03 | Isolate endpoint | host_id | {} | Yes | Required plugin: endpoint-agent isolation |
| END-04 | Stop suspicious service | service | {} | Yes | Local Linux systemd or Windows service adapter |
| END-05 | Collect forensic information | host_id | {} | No | Local host bounded snapshot; not disk/memory imaging |
| END-06 | Restart service | service | {} | No | Local Linux systemd or Windows service adapter |
| INC-01 | Create incident | none | {} | No | Create/reuse one incident for the alert |
| INC-02 | Change severity | none | severity | No | Change the stored incident severity after review |
| INC-03 | Add IOC | none | ioc_type, value | No | Add a normalized IOC to the incident |
| INC-04 | Correlate alerts | none | alert_ids | No | Record links to existing alert IDs; does not merge incidents |
| INC-05 | Assign incident | none | assignee | No | Assign an active analyst/admin operator |
| INC-06 | Close incident | none | resolution | No | Close only when no response actions remain unresolved |
| INC-07 | Add investigation note | none | note | No | Append investigation note |
| NOT-01 | Notify SOC analyst | none | message | No | Durable offline SOC inbox notification |
| NOT-02 | Escalate incident | none | message | No | Escalated incident status plus inbox message |
| NOT-03 | Request administrator approval | none | action_id, message | No | Notify administrator about a specific existing pending approval |
| NOT-04 | Generate incident report | none | {} | No | Persist and export an incident report as JSON |
| NOT-05 | Send action result | none | action_id | No | Post same-incident action result to the offline inbox |

## Parameter rules

- `protocol`: `tcp` or `udp`; port is an integer in 1–65535.
- `packets_per_second`: integer in 1–100000. Native rate limits have independent buckets for input, output and each forwarding direction; they are not a global bandwidth cap.
- `process_start`: exact observed Linux kernel start ticks; see `process-info`.
- `sha256`: 64 hexadecimal characters matching the observed file.
- `severity`: informational, low, medium, high, or critical.
- `ioc_type`: ip, domain, url, or sha256; `value` must validate as that type.
- `alert_ids`: 1–20 existing alert IDs. AI may use only IDs in its correlation context.
- `assignee`: existing active analyst/admin operator username.
- `action_id`: action belonging to the same alert/incident; NOT-03 additionally requires an active pending approval.
- `message`, `note`, `resolution`: non-empty text, at most 4000 characters.
- `role`: exact managed application role identifier.

## Reversibility limits

Reversal restores recorded control state, not the consequences of elapsed time. A killed process cannot be resurrected with its memory, revoked credentials are not restored, and notifications/history cannot be unsent. Rollback requires separate approval and refuses to overwrite a newer resource operation. Plugins for actions marked reversible must implement rollback and verify_rollback, or the operation cannot be safely advertised as reversible.

## Windows and external systems

The integrated edition exposes OS-account actions for the machine running the SIEM. Linux uses fixed local utilities and `/etc` evidence; Windows uses the fixed PowerShell adapter. Generic API-key/session revocation, URL/domain enforcement, and endpoint isolation remain unavailable until a target-specific connector is installed. Run the catalogue to inspect configured providers; a listed provider does not prove that privileges or target software are ready.
