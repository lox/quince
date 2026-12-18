// @amp-agent-mode {"key":"reviewbot-v1","label":"reviewbot-v1"}
// @amp-agent-mode {"key":"reviewbot-v1-escalate","label":"reviewbot-v1-escalate"}

export const description =
  "Pins the production reviewbot-v1 agent and Oracle models, and the second reviewer used for escalation. Install in the Amp account that runs gateway reviews."

const model = "openai/gpt-6.2-sol"
// A different model family finds issues the first reviewer misses; it supports high effort, not medium.
const escalationModel = "deepseek/deepseek-v4.1-flash"

export default function (amp) {
  const reviewer = amp.createAgent({
    extends: "medium",
    model,
    reasoningEffort: "medium",
    oracle: { model, reasoningEffort: "high" },
    display: { label: "reviewbot-v1" },
  })
  amp.registerAgentMode({
    key: "reviewbot-v1",
    description: "Production code review with a fixed main model. Use for amp-reviewbot reviews.",
    agent: reviewer.definition,
  })
  const second = amp.createAgent({
    extends: "medium",
    model: escalationModel,
    reasoningEffort: "high",
    oracle: { model: escalationModel, reasoningEffort: "high" },
    display: { label: "reviewbot-v1-escalate" },
  })
  amp.registerAgentMode({
    key: "reviewbot-v1-escalate",
    description: "Second code reviewer the gateway runs when reviewbot-v1 finds two or more high-severity issues.",
    agent: second.definition,
  })
}
