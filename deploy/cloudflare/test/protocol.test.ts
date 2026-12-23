// Holds src/protocol.ts to the bytes crates/icy-approve/src/crypto.rs signs.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  approvalDecisionBytes,
  authChallengeBytes,
  freezeCommandBytes,
  fromHex,
  parseDeviceFrame,
  toHex,
} from "../src/protocol.ts";

const domain = (name: string) => Buffer.from(`icy.v1.${name}\0`).toString("hex");
const AT = 1_700_000_000_123; // 0x6553f100 seconds, 0x0754d4c0 nanoseconds

test("an answer's signed bytes", () => {
  const bytes = (verdict: "allow" | "deny") =>
    toHex(approvalDecisionBytes("00112233-4455-6677-8899-aabbccddeeff", verdict, new Uint8Array(32).fill(7), "owner", AT));
  const rest = `${"07".repeat(32)}00${"0000000000000005"}6f776e6572${"000000006553f100"}0754d4c0${"00"}`;
  assert.equal(bytes("allow"), `${domain("approval_decision")}00112233445566778899aabbccddeeff00${rest}`);
  assert.equal(bytes("deny"), `${domain("approval_decision")}00112233445566778899aabbccddeeff02${rest}`);
});

test("a freeze's signed bytes", () => {
  assert.equal(toHex(freezeCommandBytes(true, AT)), `${domain("freeze_command")}0001000000006553f1000754d4c0`);
  assert.equal(toHex(freezeCommandBytes(false, AT)), `${domain("freeze_command")}0000000000006553f1000754d4c0`);
});

test("a computer's name is measured in bytes, not characters", () => {
  assert.equal(
    toHex(authChallengeBytes("é", new Uint8Array(32).fill(1))),
    `${domain("auth_challenge")}0000000000000002c3a9${"01".repeat(32)}`,
  );
});

test("hex of the wrong length or alphabet is refused", () => {
  assert.equal(fromHex("00", 32), null);
  assert.equal(fromHex("zz", 1), null);
  assert.equal(fromHex(undefined, 1), null);
});

test("only a device's frame is read", () => {
  assert.equal(parseDeviceFrame("{"), null);
  assert.equal(parseDeviceFrame('{"direction":"cloud_to_device","frame":{"type":"heartbeat","payload":{}}}'), null);
  assert.equal(parseDeviceFrame('{"direction":"device_to_cloud","frame":{"type":"heartbeat","payload":{}}}')?.type, "heartbeat");
});
