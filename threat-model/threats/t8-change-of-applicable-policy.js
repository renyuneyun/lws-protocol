(function () {
    var threat = {
        id: "T8",
        name: "Change of Applicable Policy via Up Link",
        desc: "Access to a resource is frequently governed by policies expressed in terms of the resource's position in the containment hierarchy. Changing the up link of a resource may therefore widen or narrow the set of agents that can access it, without any policy being edited and without the content of the resource changing.",
        response: [
            {
                id: "R12",
                name: "Surface the Policy Difference Before the Move",
                type: "Reduce",
                status: "proposed",
                desc: "Making the consequence of the up link change visible to the storage controller and to the agent requesting the move is a useful mitigation, though how an implementation does so is outside the scope of the specification.",
                owner: "Client (P3) presenting the change, with the Resource Server (P4) supplying the applicable policy",
                remainingThreat: "The specification says the disclosure mechanism is out of scope, so an agent can still move a resource into a more permissive container without being told.",
                nextAction: "Define a minimum disclosure obligation on the server, such as describing the applicable policy of the destination container in the response to a move, rather than leaving it entirely to implementations.",
            },
        ],
        elements: ["P1", "P3", "C4", "F14"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Information Disclosure",
        likelihood: "Medium",
        impact: "Medium",
        severity: "Medium",
        riskBasis: "The consequence is visible to the moving agent only if the implementation surfaces it; the specification places the disclosure mechanism out of scope. Impact is a widened or narrowed agent set without a policy edit.",
        relatedThreats: ["T9"],
        relatedNote: "T8 and T9 both arise from the containment hierarchy leaking or shifting policy; T8 concerns the agent's own move, T9 concerns a third party observing it.",
    };

    window.ThreatModel.register(threat);
})();