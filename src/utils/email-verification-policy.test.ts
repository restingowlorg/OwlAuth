import { isVerifiedEmailRequired } from "./email-verification-policy";

describe("isVerifiedEmailRequired", () => {
  const verified = { emailVerifiedAt: new Date() };
  const unverified = { emailVerifiedAt: null };

  it("requires nothing for a flow the policy does not list", () => {
    expect(isVerifiedEmailRequired("login", unverified, ["recovery"])).toBe(false);
    expect(isVerifiedEmailRequired("login", unverified, [])).toBe(false);
  });

  it("refuses an unverified account for a listed flow", () => {
    expect(isVerifiedEmailRequired("login", unverified, ["login"])).toBe(true);
  });

  it("allows a verified account for a listed flow", () => {
    expect(isVerifiedEmailRequired("login", verified, ["login"])).toBe(false);
  });

  it("refuses an account with no state record for a listed flow", () => {
    expect(isVerifiedEmailRequired("recovery", null, ["recovery"])).toBe(true);
  });
});
