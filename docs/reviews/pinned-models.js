// @amp-agent-mode {"key":"quince","label":"quince"}
// @amp-agent-mode {"key":"quince-escalate","label":"quince-escalate"}

export const description =
  "Pins the models for both Quince reviewers and their Oracles. Install in the Amp account that runs Quince reviews."

const model = "openai/gpt-6.2-sol"
// A different model family finds issues the first reviewer misses; it supports high effort, not medium.
const escalationModel = "deepseek/deepseek-v4.1-flash"

export default function (amp) {
  const reviewer = amp.createAgent({
    extends: "medium",
    model,
    reasoningEffort: "medium",
    oracle: { model, reasoningEffort: "high" },
    display: { label: "quince" },
  })
  amp.registerAgentMode({
    key: "quince",
    description: "Primary reviewer for Quince pull request checks.",
    agent: reviewer.definition,
  })
  const second = amp.createAgent({
    extends: "medium",
    model: escalationModel,
    reasoningEffort: "high",
    oracle: { model: escalationModel, reasoningEffort: "high" },
    display: { label: "quince-escalate" },
  })
  amp.registerAgentMode({
    key: "quince-escalate",
    description: "Independent second reviewer for Quince escalations.",
    agent: second.definition,
  })
}
