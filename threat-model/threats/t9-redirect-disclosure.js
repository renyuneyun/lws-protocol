(function () {
    var threat = {
        id: "T9",
        name: "Redirect Disclosure of a Moved Resource",
        desc: "A 301 Moved Permanently response left behind at a previous identifier discloses the new identifier of a resource to agents that may not be authorized to access it. Where identifiers are derived from the containment hierarchy, it additionally discloses the new position of the resource in that hierarchy, and hence the container it was moved into.",
        response: [
            {
                id: "R13",
                name: "Apply Resource Access Control to Redirects",
                type: "Reduce",
                status: "existing",
                desc: "Servers SHOULD apply the same access control to such responses as to the moved resource itself, and MAY respond with 404 Not Found instead.",
                owner: "Resource Server (P4)",
                remainingThreat: "Both mitigations are SHOULD/MAY, so a conforming server may still emit an unauthenticated 301. Where identifiers encode the hierarchy, the disclosure includes the destination container.",
                nextAction: "Decide whether the redirect response is normative enough to be tested, and if so make the access-control requirement a MUST for storages that preserve identifiers.",
            },
        ],
        elements: ["P4", "C4"],
        taxonomyName: "Privacy",
        taxonomyClass: "Information Disclosure",
        likelihood: "Medium",
        impact: "Low",
        severity: "Low",
        riskBasis: "Access control on a redirect response is a SHOULD and 404 is a MAY, so a conforming server may still disclose the new identifier. Impact is disclosure of an identifier and, for hierarchy-derived identifiers, of the destination container.",
    };

    window.ThreatModel.register(threat);
})();