# Threat discussion diagrams

LikeC4 dynamic views derived from the threat entries in `../threats/t*.js`.

**The threat text is the ground truth.** The diagrams are derived from it and
exist to make discussion easier; they are not a second source of truth and are
not intended to be embedded in the specification. If a diagram and the threat
text disagree, the threat text wins until the group decides otherwise — and
any decision reached in a diagram discussion must be written back to the threat
text as well as to the diagram source.

## View it

The diagrams are meant to be read live in a browser; no static images are
generated or committed.

```bash
# from the repository root
likec4 start threat-model/diagrams
```

Then open the printed URL and pick a `T<n>` view. `likec4 validate
threat-model/diagrams` checks the project. A self-contained HTML build is also
possible without a browser download:

```bash
likec4 build --output-single-file -o /tmp/lws-threat-build threat-model/diagrams
# open /tmp/lws-threat-build/index.html
```

Requires the `likec4` CLI (tested with 1.62.0). Graphviz `dot` is optional for
live preview.

## What is here

| File | Role |
| --- | --- |
| `likec4.config.json` | Defines the `lws-threat-model` project and pulls in the shared architecture model from `../../lws10-core/diagrams` via `include.paths`. |
| `threat-actors.c4` | Analysis-only participants (Attacker, Client B, Rogue Issuer, Token Holder, Unauthorized Agent, Subscriber, Identifier Reader, Untrusted Authorization Server). They are not part of the LWS architecture and appear only in these views. |
| `tm-t<n>-*.c4` | One dynamic view per threat, named `tm-t<n>-…`, so it can be referenced from the threat entry or a review comment. |

The core model (`lws10-core/diagrams/lws10-core.c4`) is unchanged and remains
the single source for architecture elements. Because the views are in a
different LikeC4 project, references to core elements use their full FQN, e.g.
`app-context.lws-client` or `owner-context.lws-server.authorization-server`.

## Threat ↔ view matrix

| Threat | Severity | Elements (from threat) | View id | Steps |
| --- | --- | --- | --- | --- |
| T1 Injected Identity Providers | High | P1, C2, C3, C4 | `tm-t1-injected-identity-providers` | 10 |
| T2 Impersonation through Credentials | High | P3, P4, P5 | `tm-t2-impersonation-through-credentials` | 9 |
| T3 Client ID Impersonation (User AS) | Medium | P3, P2 | `tm-t3-client-id-impersonation-user-as` | 6 |
| T4 Client ID Impersonation (Resource AS) | Critical | P2, P3, P5 | `tm-t4-client-id-impersonation-resource-as` | 8 |
| T5 Access Token Replay | High | P4, P5, C4, F8, F14 | `tm-t5-access-token-replay` | 6 |
| T6 Subscription Abuse | Medium | P4, C4 | `tm-t6-subscription-abuse` | 5 |
| T7 Privilege Combination on Move | Medium | P4, C4, F14 | `tm-t7-privilege-combination-on-move` | 7 |
| T8 Change of Applicable Policy | Medium | P1, P3, C4, F14 | `tm-t8-change-of-applicable-policy` | 7 |
| T9 Redirect Disclosure | Low | P4, C4 | `tm-t9-redirect-disclosure` | 4 |
| T10 Retained Identifier Disclosure | Low | P1, C4 | `tm-t10-retained-identifier-disclosure` | 6 |
| T11 Untrusted Discovery Metadata | High | P3, P2, P4, P5, F3, F5 | `tm-t11-untrusted-discovery-metadata` | 14 |
| T12 Notification Activity Tracking | Low | P3, P4, C4 | `tm-t12-notification-activity-tracking` | 5 |

Severity is this document's analysis (see `../index.html` Risk Summary), not a
Working Group assessment.

### Notes on individual diagrams

- **T4** and **T3** are the same impersonation mechanism at two different
  authorization servers; they are kept as separate views because T3 can use a
  redirect-based check and T4 has no redirect. T4's second `alt` branch records
  that R7's verification mechanism is still unspecified.
- **T5** and **T11** follow the post-#325 OAuth wording: audience is a
  **realm URI**, and discovery uses the `WWW-Authenticate` `realm` /
  `resource_metadata` challenge with the two Realm Binding checks.
- **T8** is a proposed response (R12) whose mechanism the specification leaves
  out of scope; the view shows both the surfaced and not-surfaced paths.
- **T10** is drawn as a non-message concern even though it uses the sequence
  renderer (it is about what an identifier encodes, not a message exchange).
  Reviewers may prefer to discuss it from the threat text rather than the view.
- **T6** and **T12** treat notifications as a capability of the Resource Server
  / LWS Storage because the architecture model has no separate notification
  element yet; the views are marked with that modelling gap.

## Legend used inside diagram notes

- `[spec]` — a protocol step or requirement defined by the specification, with
  the relevant section id where practical (`lws10-core`, `lws10-oauth`).
- `[R<n>]` / `[check]` — a response/verification recorded in the threat entry.
- `[assumption]` — an attacker capability or a step not defined by the
  specification.
- `[open]` — a question to settle in review.

## Updating

Edit the threat entry first (it is the ground truth), then the corresponding
`.c4` view, then run `likec4 validate threat-model/diagrams` and
`likec4 export json threat-model/diagrams -o /tmp/out.json` to confirm the view
is still a `dynamic` view with `variant: sequence`.