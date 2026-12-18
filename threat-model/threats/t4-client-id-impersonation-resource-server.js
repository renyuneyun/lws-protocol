(function () {
    var threat = {
        id: "T4",
        name: "Client ID Impersonation (to Resource Authorization Server)",
        desc: "The Client (Client A) may pretend to be another Client (Client B), to gain authorization to Resources it should not have.",
        relatedThreats: ["T3"],
        relatedNote: "T3 and T4 are the same impersonation mechanism at two different authorization servers (User vs Resource). They are retained separately because the available verification differs: T3 can use the redirect-based check, T4 has no redirect and needs a different mechanism.",
        response: [
            {
                id: "R6",
                name: "Verification and Proof from User Authorization Server",
                type: "Transfer",
                status: "proposed",
                transferReceiver: "The User Authorization Server (P2), which issues the proof",
                desc: "The User Authorization Server verifies the identity of the Client, issuing a proof accompanying the Client's request to the Resource Authorization Server, which in turn verifies that the proof is authentic with the User Authorization Server.",
                owner: "User Authorization Server (P2), with the Resource Authorization Server (P5) as verifier",
                remainingThreat: "The Resource Authorization Server now trusts the User Authorization Server's assertion about client identity. If the User Authorization Server is compromised or colludes, the Resource Authorization Server cannot detect the impersonation independently.",
                nextAction: "Specify the proof format and the freshness and audience constraints the Resource Authorization Server must check, so that the transferred trust is bounded.",
            },
            {
                id: "R7",
                name: "Verification from Resource Authorization Server",
                type: "Reduce",
                status: "proposed",
                desc: "The Resource Authorization Server verifies the identity of the Client. Because there is no OIDC redirect during this interaction, this verification requires a different mechanism from the CID Document verification in R5. An appropriate different mechanism is therefore needed.",
                owner: "Resource Authorization Server (P5)",
                remainingThreat: "This response names the need for a mechanism but does not provide one, so the threat remains unmitigated until that mechanism is specified.",
                nextAction: "Choose and normatively specify a client authentication mechanism for the token endpoint (for example a client key bound to the access token), or record that client authentication is out of scope.",
                dependsOn: "R6",
            },
        ],
        elements: ["P2", "P3", "P5"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Spoofing",
        likelihood: "High",
        impact: "High",
        severity: "Critical",
        riskBasis: "The specification states that verifying the Client at the Resource Authorization Server requires a mechanism different from the redirect check, and that mechanism is not provided (R7). With no specified mechanism, the check is absent by default.",
    };

    window.ThreatModel.register(threat);
})();