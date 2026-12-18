(function () {
    var threat = {
        id: "T5",
        name: "Access Token Replay Against Another Storage",
        desc: "An attacker who obtains a bearer access token can present it to the storage it was issued for. Because the audience of an access token is the storage rather than an individual resource, a stolen token is usable for every resource within that storage that the agent is authorized to access, including after the legitimate client has discarded it.",
        response: [
            {
                id: "R8",
                name: "Audience and Sender Constraint",
                type: "Reduce",
                status: "existing",
                desc: "The access token audience is restricted to a single storage URI, and the specification describes sender-constrained tokens such as OAuth 2.0 Demonstrating Proof of Possession (DPoP) to bind a token to a client key.",
                owner: "Authorization Server (P5) issuing the token, with the Resource Server (P4) as verifier",
                remainingThreat: "An audience restriction does not stop an exfiltrated token from being replayed to the intended storage server. Only sender constraint limits use to the holder of the corresponding key, and it is not mandated.",
                nextAction: "Decide whether DPoP-bound access tokens are required or optional for LWS storages, and state the consequence for storages that do not support them.",
            },
            {
                id: "R9",
                name: "Short Token Lifetime",
                type: "Reduce",
                status: "existing",
                desc: "Authorization servers are recommended to issue access tokens with short lifetimes (300 seconds or less), limiting the window in which an exfiltrated token is usable.",
                owner: "Authorization Server (P5)",
                remainingThreat: "A short lifetime bounds but does not prevent replay during the validity window, and a stolen refresh path or a long-lived credential re-obtains fresh tokens.",
                nextAction: "Record the maximum acceptable token lifetime that a conforming storage server may assume when validating tokens.",
            },
        ],
        elements: ["P4", "P5", "C4", "F8", "F14"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Tampering",
        likelihood: "Medium",
        impact: "High",
        severity: "High",
        riskBasis: "Access tokens are bearer tokens presented in an Authorization header; the Security Considerations state a stolen token is usable for every resource in the storage it is scoped to. Exposure persists for the token lifetime.",
        relatedThreats: ["T4"],
        relatedNote: "T4 concerns who may obtain a token; T5 concerns what a token can do once it is stolen. Both act on the token boundary between the Authorization Server and the Resource Server.",
    };

    window.ThreatModel.register(threat);
})();