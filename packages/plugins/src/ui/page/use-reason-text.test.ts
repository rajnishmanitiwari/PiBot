import { createTranslator, failureReasonKey, runErrorText } from "@pibot/i18n";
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

  it("points the failure text at the connection's authorization setting", () => {
    expect(runErrorText("connector_auth_not_configured", createTranslator("en"))).toBe(
      "Authorization isn't set up for this connection. Choose an authorization method in its settings.",
    );
    expect(runErrorText("connector_auth_not_configured", createTranslator("zh"))).toBe(
      "此连接尚未设置授权方式。请在连接设置中选择一种授权方式。",
    );
  });

  it("returns undefined for an unknown code", () => {
    expect(connectionUseReasonKey("connector_no_such_code")).toBeUndefined();
  });
});
