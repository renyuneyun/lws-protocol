/*
 *  Copyright 2026 Legendary Requirements
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

(function () {
    // set up debugger output
    // you can toggle different debugging namespaces by adjusting the
    // value passed via a debug query parameter.
    // e.g., ?debug=* will turn on all debugging output
    // while ?debug=render will turn on just the render debugging output
    // the value is a regex against debugging namespaces
    ///////////////////////////////////////////////////////////////////////
    if (typeof debug === "undefined") {
        var debug = function () {};
    } else {
        const params = new URLSearchParams(window.location.search);
        const debug_param = params.get("debug");
        if (debug_param) {
            localStorage.debug = debug_param;
            console.log(`Debugging ${debug_param} enabled`);
        }
    }

    // Set up globals
    ///////////////////////////////////////////////////////////////////////
    var threats = []; // Populated by calling RegisterThreats
    var threatCategories = []; // Populated by calling RegisterCategories

    // render(config, document)
    // Renders all the threats, creating both a Table of Contents and
    // Threat Details sections
    ///////////////////////////////////////////////////////////////////////
    function render(config, document) {
        var renderLog = debug("render");
        console.log("Starting render");

        tocElement = document.querySelector(config.threatModelTocSelector);
        if (!tocElement) {
            console.warn("No Threat Toc found. Selector: ${config.threatModelTocSelector}");
        } else {
            renderToc(threats, tocElement);
        }

        detailsElement = document.querySelector(config.threatModelDetailsSelector);
        if (!detailsElement) {
            console.warn("No Threat Section found. Selector: ${config.threatModelDetailsSelector}");
        } else {
            renderThreats(threats, detailsElement, tocElement);
        }

        var summaryElement = document.querySelector(config.threatModelRiskSummarySelector || "#threat-model-risk-summary-body");
        if (summaryElement) {
            renderRiskSummary(threats, summaryElement);
        }
    }

    function renderRiskSummary(threats, summaryElement) {
        var order = { Critical: 0, High: 1, Medium: 2, Low: 3 };
        var sorted = threats.slice().sort(function (a, b) {
            var diff = (order[a.severity] === undefined ? 9 : order[a.severity]) -
                (order[b.severity] === undefined ? 9 : order[b.severity]);
            return diff !== 0 ? diff : parseInt(a.id.slice(1), 10) - parseInt(b.id.slice(1), 10);
        });

        summaryElement.innerHTML = sorted
            .map(function (threat) {
                var badge = (threat.severity || "unspecified").toLowerCase().replace(/\s+/g, "-");
                return `
          <tr>
            <td><a href="#${makeId(threat)}">${threat.id}. ${threat.name}</a></td>
            <td>${threat.taxonomyClass || ""}</td>
            <td>${threat.likelihood || "unspecified"}</td>
            <td>${threat.impact || "unspecified"}</td>
            <td><span class="risk-badge risk-${badge}">${threat.severity || "unspecified"}</span></td>
          </tr>`;
            })
            .join("");
    }

    function areRenderTocInputsGood(threats, tocElement) {
        console.log("areRenderTocInputsGood", threats, tocElement);
        if (!threats || !threats.length) {
            console.warn("No threats to render in renderToc");
            return false;
        }

        if (!threatCategories || !threatCategories.length) {
            console.warn("No threat categories to render in renderToc");
            return false;
        }

        if (!tocElement) {
            console.error(`Target table of contents element must be passed to renderToc, but tocElement is ${tocElement}.`);
            return false;
        }

        return true;
    }

    function renderToc(threats, tocElement) {
        console.log("renderToc", threats);

        if (!areRenderTocInputsGood(threats, tocElement)) {
            return;
        }

        var threatCount = 1;
        let tocHtml = threatCategories
            .map((category) => {
                return `
        <p class="threatCategory">${category.name}</p>
        <ol class="threat-toc">
          ${category.threats
              .map((threatId) => {
                  threatCount++;
                  return renderTocEntry(threatId);
              })
              .join("")}
        </ol>
        `;
            })
            .join("");

        tocElement.innerHTML = `
      <h2>Threat List</h2>
        ${tocHtml}
      `;
        return;

        function renderTocEntry(threatId) {
            console.log("renderTocEntry", threatId);
            let threatValue = threatId.substring(1);

            let threat = getThreat(threatId);
            if (!threat) {
                return `<li value="${threatValue}">Threat ${threatId} not found</li>`;
            }

            let id = makeId(threat);

            return `<li value="${threatValue}"><a href="#${id}">${threat.name}</a> ${renderTags(threat)}
    </li>`;
        }

        return;
    }

    function getThreat(threatId) {
        console.log("getThreat", threatId);
        let threat = threats.find((threat) => threat.id === threatId);
        return threat;
    }

    function makeId(threat) {
        var id = `${threat.id}-${threat.name}`;
        id = id.toLowerCase();
        id = id.replace(/ /g, "-");
        return id;
    }

    function areRenderThreatInputsGood(threats, detailsElement) {
        if (!threats || !threats.length) {
            console.warn("No threats to render in renderThreats");
            return false;
        }

        if (!detailsElement) {
            console.error(`Target Threat Details element must be passed to renderThreats but detailsElement is ${detailsElement}.`);
            return false;
        }
        return true;
    }

    function renderThreats(threats, detailsElement, tocElement) {
        console.log("renderThreats", threats);

        // note that tocElement is optional
        // if not present, the threat will not have a link to the TOC
        if (!areRenderThreatInputsGood(threats, detailsElement)) {
            return;
        }

        let threatsHtml = threatCategories
            .map((category) => {
                return `
        <p class="threatCategory">${category.name}</p>
          ${category.threats
              .map((threatId) => {
                  return renderThreat(threatId, tocElement);
              })
              .join("")}`;
            })
            .join("");

        detailsElement.innerHTML = `
      <h2>Threat Details</h2>
        ${threatsHtml}
      `;
        return;

        function renderThreat(threatId, tocElement) {
            console.log("renderThreat", threatId);
            let threat = getThreat(threatId);

            if (!threat) return `<p>Threat ${threatId} not found.</p>`;

            let id = makeId(threat);
            return `
      <section class="threatDetail">
        <h5 id="${id}">${threat.id}. ${threat.name}</h5>
      </section>
        <table class="threat">
          ${renderName(threat, tocElement)}
          ${renderDescription(threat)}
          ${renderImage(threat)}
          ${renderResponses(threat)}
          ${renderComponents(threat)}
          ${renderTaxonomy(threat)}
        </table>`;

            // now define support functions

            function renderName(threat, tocElement) {
                // tocElement to render link
                console.log("renderName", threat);
                if (!threat.name || threat.name == "") return "";

                return `
          <tr>
            <td class="threat-name">
              <section>
                <h5 id="${threat.id}.inner">${threat.id}. ${threat.name}
                  ${renderTags(threat)}
                </h5>
                ${renderTocLink(tocElement)}
              </section>
            </td>
          </tr>`;
            }

            function renderDescription(threat) {
                if (!threat.desc || threat.desc == "") return "";

                return `
        <tr>
          <td class="threat-description">
            ${threat.desc}
          </td>
        </tr>
        `;
            }

            function renderComponents(threat) {
                if (!threat.elements || !threat.elements.length) return "";

                return `<tr>
          <td class="affected-component">Affected Components: ${threat.elements.map((element) => `<a>${element}</a>`).join(", ")}</td>
        </tr>${
            threat.relatedThreats && threat.relatedThreats.length
                ? `<tr>
          <td class="related-threats">Related Threats: ${threat.relatedThreats
              .map((id) => `<a href="#${makeId(getThreat(id) || { id: id, name: id })}">${id}</a>`)
              .join(", ")}${threat.relatedNote ? ` &mdash; ${threat.relatedNote}` : ""}</td>
        </tr>`
                : ""
        }`;
            }

            function renderTocLink(tocElement) {
                if (!tocElement) return "";

                var selector = `#${tocElement.id}`; // the toc element MUST have an id
                return `<span class="index-link">[<a href="${selector}">Threat List</a>]</span>`;
            }

            function renderImage(threat) {
                let image = threat.image;

                console.log("renderImage", threat);
                if (!threat || !image || !image.src) return "";

                let id = makeId(threat);
                return `
          <tr>
            <td class="threat-image">
            <figure id="threat-image-${id}">
              <img src="${image.src}" alt="${image.alt}" />
              <figcaption>${image.caption}</figcaption>
            </figure>
            </td>
          </tr>`;
            }

            function renderTaxonomy(threat) {
                let taxonomyName = threat?.taxonomyName;
                let taxonomyClass = threat?.taxonomyClass;

                console.log("renderTaxonomy", taxonomyName);
                if (!taxonomyName) return "";

                return `
          <tr>
            <td class="taxonomy">Threat Taxonomy: ${taxonomyName} (${taxonomyClass})</td>
          </tr>${renderRisk(threat)}`;
            }

            function renderRisk(threat) {
                if (!threat.severity) return "";

                let badge = threat.severity.toLowerCase().replace(/\s+/g, "-");
                return `
          <tr>
            <td class="risk">Severity: <span class="risk-badge risk-${badge}">${threat.severity}</span>
              &mdash; Likelihood: ${threat.likelihood || "unspecified"},
              Impact: ${threat.impact || "unspecified"}${
                  threat.riskBasis
                      ? `<p class="risk-basis"><strong>Basis:</strong> ${threat.riskBasis}</p>`
                      : ""
              }</td>
          </tr>`;
            }
            function renderResponses(threat) {
                let responses = threat.response;
                console.log("renderResponses", responses);
                if (!responses || !responses.length) return "No responses.";

                let responseHtml = responses
                    .map(
                        (response) => `
          <tr>
        <td class="response-name">${response.id}. ${response.name}${
            response.type ? ` <span class="response-type">[${response.type}]</span>` : ""
        }</td>
          </tr>
          <tr>
        <td class="response-desc">
          ${response.desc}
          ${renderResponseField("Owner", response.owner)}
          ${renderResponseField("Transferred to", response.transferReceiver)}
          ${renderResponseField("Remaining threat", response.remainingThreat)}
          ${renderResponseField("Next action", response.nextAction)}
        </td>
          </tr>
          `,
                    )
                    .join("");

                return responseHtml;
            }

            function renderResponseField(label, value) {
                if (!value) return "";
                return `<p class="response-field"><strong>${label}:</strong> ${value}</p>`;
            }
        }

        detailsElement.innerHTML = `
    <h2>Threat Details</h2>
    ${threatHtml}
    `;
        console.log(detailsElement.innerHTML);
        return;
    }

    function renderTags(threat) {
        console.log("renderTags", threat);
        let tags = threat?.tags;
        if (!tags || !tags.length) return "";

        let tagsHtml = tags
            .map(
                (tag) => `
          <span class="threat-tag threat-tag-${tag}">${tag}</span>
        `,
            )
            .join("");

        return tagsHtml;
    }

    function register(threat) {
        console.log("register", threat);

        if (!validate(threat)) {
            console.log("Registration failed. Invalid criteria.", threat);
            return;
        }

        threats.push(threat);
    }

    function registerCategories(categories) {
        console.log("registerCategories", categories);
        threatCategories = categories;
    }

    function validate(threat) {
        return validateThreat(threat);
    }

    function validateThreat(threat) {
        var problems = [];

        if (!threat || typeof threat !== "object") {
            return report(threat, ["threat is not an object"]);
        }

        ["id", "name", "desc", "taxonomyName", "taxonomyClass"].forEach(function (field) {
            if (!isNonEmptyString(threat[field])) {
                problems.push(field + " is required");
            }
        });

        if (!/^T\d+$/.test(threat.id || "")) {
            problems.push("id must look like T1");
        }

        problems = problems.concat(validateRisk(threat));

        if (!Array.isArray(threat.elements) || !threat.elements.length) {
            problems.push("elements must list at least one model element");
        } else {
            threat.elements.forEach(function (element) {
                if (!/^[EFCPO]\d+$/.test(element)) {
                    problems.push("elements contains a non-canonical id: " + element);
                }
            });
        }

        if (!Array.isArray(threat.response) || !threat.response.length) {
            problems.push("response must contain at least one response");
        } else {
            threat.response.forEach(function (response, index) {
                var where = "response[" + index + "]";
                ["id", "name", "type", "desc"].forEach(function (field) {
                    if (!isNonEmptyString(response[field])) {
                        problems.push(where + "." + field + " is required");
                    }
                });
                if (!/^R\d+$/.test(response.id || "")) {
                    problems.push(where + ".id must look like R1");
                }
                if (!/^(Eliminate|Reduce|Transfer|Accept)$/.test(response.type || "")) {
                    problems.push(where + ".type must be one of Eliminate, Reduce, Transfer, Accept");
                }
                ["owner", "remainingThreat", "nextAction"].forEach(function (field) {
                    if (!isNonEmptyString(response[field])) {
                        problems.push(where + "." + field + " is required");
                    }
                });
                if (response.type === "Transfer" && !isNonEmptyString(response.transferReceiver)) {
                    problems.push(where + " is a Transfer and must name a transferReceiver");
                }
            });
        }

        return report(threat, problems);
    }

    function validateRisk(threat) {
        var problems = [];
        var levels = ["Low", "Medium", "High"];
        var matrix = {
            "High|High": "Critical",
            "High|Medium": "High",
            "Medium|High": "High",
            "High|Low": "Medium",
            "Medium|Medium": "Medium",
            "Low|High": "Medium",
            "Medium|Low": "Low",
            "Low|Medium": "Low",
            "Low|Low": "Low",
        };

        ["likelihood", "impact", "severity", "riskBasis"].forEach(function (field) {
            if (!isNonEmptyString(threat[field])) {
                problems.push(field + " is required");
            }
        });

        if (problems.length) {
            return problems;
        }

        ["likelihood", "impact"].forEach(function (field) {
            if (levels.indexOf(threat[field]) === -1) {
                problems.push(field + " must be one of Low, Medium, High");
            }
        });

        if (problems.length) {
            return problems;
        }

        var expected = matrix[threat.likelihood + "|" + threat.impact];
        if (expected && expected !== threat.severity) {
            problems.push(
                "severity is " + threat.severity + " but likelihood=" + threat.likelihood +
                " and impact=" + threat.impact + " imply " + expected
            );
        }

        return problems;
    }

    function isNonEmptyString(value) {
        return typeof value === "string" && value.trim() !== "";
    }

    function report(threat, problems) {
        if (!problems.length) {
            return true;
        }
        var label = threat && threat.id ? threat.id : "(unknown threat)";
        console.error("Threat " + label + " failed validation:\n  - " + problems.join("\n  - "));
        return false;
    }

    var ThreatModel = {
        render,
        renderToc,
        renderThreats,
        register,
        registerCategories,
        validate,
    };

    window.ThreatModel = ThreatModel;
})();
