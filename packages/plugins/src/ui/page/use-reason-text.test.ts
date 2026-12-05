import { failureReasonKey } from "@pibot/i18n";
import { describe, expect, it } from "vitest";
import { connectionUseReasonKey } from "./use-reason-text.ts";

describe("connectionUseReasonKey", () => {
  it("maps the not-configured auth failure to its own reason text", () => {
    expect(connectionUseReasonKey("connector_auth_not_configured")).toBe(
      "connectors.useReason.auth_not_configured",
    );
  });

  it("keeps the sign-in prompt for the reauthorization failure", () => {
    expect(connectionUseReasonKey("connector_auth_required")).toBe(
      "connectors.useReason.auth_required",
    );
  });

  it("resolves the failure text for receipts and error surfaces", () => {
    expect(failureReasonKey("connector_auth_not_configured")).toBe(
      "connectors.failure.connector_auth_not_configured",
    );
  });

  it("returns undefined for an unknown code", () => {
    expect(connectionUseReasonKey("connector_no_such_code")).toBeUndefined();
  });
});
