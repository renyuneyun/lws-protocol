(function () {
    var threat = {
        id: "T12",
        name: "Activity Tracking and Actor Disclosure via Notifications",
        desc: "Notifications inherently reveal when resources change, and the timing of notifications can reveal usage patterns even when content is not disclosed. Including the actor property in a notification additionally reveals who made a change, which may be inappropriate in some contexts.",
        response: [
            {
                id: "R17",
                name: "Omit Actor by Default and Restrict Subscriber Visibility",
                type: "Reduce",
                status: "existing",
                desc: "The actor property SHOULD be omitted by default and servers MAY make its inclusion configurable, while subscribers SHOULD only receive notifications for resources they are authorized to access.",
                owner: "Resource Server (P4) operating the notification service",
                remainingThreat: "Timing analysis remains possible for any subscriber authorized to observe the resource, because the specification offers no timing obfuscation. Actor omission is a SHOULD, not a MUST.",
                nextAction: "Decide whether actor omission should be a MUST, and record explicitly that notification timing is an accepted, unmitigated observation channel for authorized subscribers.",
            },
        ],
        elements: ["P3", "P4", "C4"],
        taxonomyName: "Privacy",
        taxonomyClass: "Information Disclosure",
        likelihood: "Medium",
        impact: "Low",
        severity: "Low",
        riskBasis: "Any subscriber authorized to observe a resource receives its notifications; timing analysis is not mitigated and actor omission is a SHOULD. Impact is usage-pattern and actor disclosure to an already-authorized party.",
        relatedThreats: ["T6"],
        relatedNote: "T6 concerns abuse of the subscription mechanism for availability; T12 concerns what an authorized subscriber learns from it. They share the notification path but not the impact.",
    };

    window.ThreatModel.register(threat);
})();