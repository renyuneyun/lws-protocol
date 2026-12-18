(function () {
    var threat = {
        id: "T7",
        name: "Privilege Combination on Resource Move",
        desc: "An agent moving a resource combines a delete in the source container with a create in the destination container. A server that evaluates only the authorization to update the resource metadata allows the agent to place resources in containers it cannot write to, or to remove resources from containers it cannot delete from.",
        response: [
            {
                id: "R11",
                name: "Evaluate Both Authorizations",
                type: "Reduce",
                status: "existing",
                desc: "Servers MUST evaluate both the authorization for the delete in the source container and the authorization for the create in the destination container when servicing a move, as required by the moving-resources section.",
                owner: "Resource Server (P4)",
                remainingThreat: "The requirement covers the move operation itself. A server that exposes other composite operations, or that moves descendants as part of a container move, must apply the same reasoning; the specification requires a recursive delete authorization only for container moves.",
                nextAction: "Confirm that the recursive delete authorization requirement for container moves is testable in the conformance suite, and add the equivalent check for composite operations the specification allows servers to define.",
            },
        ],
        elements: ["P4", "C4", "F14"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Elevation of Privilege",
        likelihood: "Low",
        impact: "High",
        severity: "Medium",
        riskBasis: "Servers MUST evaluate both authorizations for a move. Residual exposure appears in composite operations a server defines and in container moves where recursive authorization is the only stated requirement.",
    };

    window.ThreatModel.register(threat);
})();