import assert from "node:assert/strict";
import test from "node:test";

const { fromRawManagedAgent } = await import("./managedAgentDto.ts");

test("managed-agent mapping preserves the durable heartbeat designation", () => {
  const mapped = fromRawManagedAgent({
    heartbeat_preflight: {
      policy_file: "/owner/policies/agent.json",
      policy_sha256: "a".repeat(64),
      heartbeat_interval_seconds: 3600,
    },
  });

  assert.deepEqual(mapped.heartbeatPreflight, {
    policyFile: "/owner/policies/agent.json",
    policySha256: "a".repeat(64),
    heartbeatIntervalSeconds: 3600,
  });
});
