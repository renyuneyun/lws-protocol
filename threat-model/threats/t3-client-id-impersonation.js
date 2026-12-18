(function () {
    var threat = {
        id: "T3",
        name: "Client ID Impersonation (to User Authorization Server)",
        desc: "The Client (Client A) may pretend to be another Client (Client B), to gain authorization it should not have.",
        relatedThreats: ["T1"],
        relatedNote: "T1 and T3 both act at the identity-provider boundary (P2/C2). T1 injects a malicious issuer into the CID Document; T3 presents another Client's identity to the User Authorization Server. They are retained as distinct mechanisms, sharing the boundary but not the vector.",
        response: [
            {
                id: "R5",
                name: "CID and Environment Verification (from User Authorization Server)",
                type: "Reduce",
                status: "existing",
                desc: "The User Authorization Server verifies the identity of the Client, by checking the environmental information (e.g., redirect URL) of the Client matches those specified in the Client CID Document. This ensures that the response sent by the User Authorization Server is to a location trusted by the claimed Client CID Document.",
                owner: "User Authorization Server (P2)",
                remainingThreat: "As long as the Client's registered locations are not compromised, impersonation is blocked. If a registered redirect location is attacker-controlled or compromised, the check passes and Client A still obtains Client B's authorization.",
                nextAction: "Specify that a Client CID Document's registered redirect locations are the only trusted response locations, and add a requirement to reject unregistered ones.",
            },
        ],
        elements: ["P3", "P2"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Spoofing",
        likelihood: "Low",
        impact: "High",
        severity: "Medium",
        riskBasis: "Exploitation requires a registered redirect or environment value to be compromised; the response notes impersonation is blocked while those locations hold. Impact is authorization granted to the wrong Client.",
    };

    window.ThreatModel.register(threat);
})();