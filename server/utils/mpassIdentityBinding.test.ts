import {
  forwardedMpassId,
  identityBindingRejection,
  isEmailShaped,
  tokenUsername,
} from "./mpassIdentityBinding";

const lower = (raw: string) => raw.trim().toLowerCase();
const normalize = (raw: string) =>
  raw.includes("@") ? lower(raw) : `${lower(raw)}@synthetic.test`;

function rejection(
  claims: Record<string, unknown>,
  headers: Partial<{ email: string; preferredUsername: string }>,
  emailSynthesised = false
) {
  return identityBindingRejection({
    claims,
    headers: { email: "", preferredUsername: "", ...headers },
    syntheticDomain: "Synthetic.Test",
    normalizeEmail: normalize,
    emailSynthesised,
  });
}

describe("forwardedMpassId", () => {
  it.each([
    [{ preferredUsername: " 123 ", email: "a@example.com" }, { mpassId: "123" }],
    [{ preferredUsername: "123", email: "456" }, { mpassId: "123" }],
    [{ preferredUsername: "", email: " 123 " }, { mpassId: "123" }],
    [
      { preferredUsername: "", email: "a@example.com" },
      { rejection: "missing_username" },
    ],
    [{ preferredUsername: " ", email: "" }, { rejection: "missing_username" }],
  ])("reads %j as %j", (headers, expected) => {
    expect(forwardedMpassId(headers)).toEqual(expected);
  });
});

describe("isEmailShaped", () => {
  it.each([
    ["jane@example.com", true],
    ["cognito:default_val", false],
    ["jane.doe", false],
    ["@example.com", false],
    ["a@b", false],
    ["a@b@c.com", false],
    ["a b@c.com", false],
  ])("reads %s as %s", (value, expected) => {
    expect(isEmailShaped(value)).toBe(expected);
  });
});

describe("tokenUsername", () => {
  it("prefers cognito:username, then username", () => {
    expect(tokenUsername({ "cognito:username": "a", username: "b" })).toBe("a");
    expect(tokenUsername({ username: "b" })).toBe("b");
    expect(tokenUsername({ username: " " })).toBe("");
    expect(tokenUsername({})).toBe("");
  });
});

describe("identityBindingRejection", () => {
  it("binds a real email to an access token through the username alone", () => {
    expect(
      rejection(
        { username: "123" },
        { email: "Jane@Example.com", preferredUsername: "123" }
      )
    ).toBeUndefined();
  });

  it("requires an id token's email to match", () => {
    const claims = { "cognito:username": "123", email: "jane@example.com" };
    expect(
      rejection(claims, { email: "JANE@example.com", preferredUsername: "123" })
    ).toBeUndefined();
    expect(
      rejection(claims, { email: "boss@example.com", preferredUsername: "123" })
    ).toBe("email_mismatch");
  });

  it("skips an id token email claim that is Cognito's placeholder", () => {
    expect(
      rejection(
        { "cognito:username": "123", email: "cognito:default_val" },
        { email: "jane@example.com", preferredUsername: "123" }
      )
    ).toBeUndefined();
  });

  it("binds a capture-off bare mPass id in the email header to the token", () => {
    expect(
      rejection({ username: "123" }, { email: "123", preferredUsername: "" }, true)
    ).toBeUndefined();
    expect(
      rejection({ username: "123" }, { email: "456", preferredUsername: "" }, true)
    ).toBe("username_mismatch");
  });

  it("requires a synthetic email to be the token user's own", () => {
    const claims = { username: "123" };
    expect(
      rejection(claims, {
        email: "123@synthetic.test",
        preferredUsername: "123",
      })
    ).toBeUndefined();
    expect(
      rejection(claims, {
        email: "456@synthetic.test",
        preferredUsername: "123",
      })
    ).toBe("synthetic_mismatch");
  });

  it.each(["jane.doe", "123abc", "４２"])(
    "treats %s on the synthetic domain as a real address",
    (localPart) => {
      expect(
        rejection(
          { username: "123" },
          { email: `${localPart}@synthetic.test`, preferredUsername: "123" }
        )
      ).toBeUndefined();
    }
  );

  it("still requires an id token's email to match a real address on the synthetic domain", () => {
    expect(
      rejection(
        { "cognito:username": "123", email: "jane.doe@synthetic.test" },
        { email: "boss@synthetic.test", preferredUsername: "123" }
      )
    ).toBe("email_mismatch");
  });

  it.each(["jane.doe@synthetic.test", "cognito:default_val@synthetic.test"])(
    "holds an email built from a bare header, %s, to the token user's id",
    (email) => {
      expect(
        rejection({ username: "123" }, { email, preferredUsername: "123" }, true)
      ).toBe("synthetic_mismatch");
    }
  );

  it("binds an email built from the token user's own bare id", () => {
    expect(
      rejection(
        { username: "123" },
        { email: "123@synthetic.test", preferredUsername: "123" },
        true
      )
    ).toBeUndefined();
  });

  it("checks the username before the email", () => {
    expect(
      rejection(
        { username: "123", email: "x@example.com" },
        { email: "y@example.com", preferredUsername: "456" }
      )
    ).toBe("username_mismatch");
  });

  it("refuses a token without a username", () => {
    expect(
      rejection({}, { email: "a@example.com", preferredUsername: "123" })
    ).toBe("token_without_username");
  });

  it("skips the synthetic rule when no synthetic domain is configured", () => {
    expect(
      identityBindingRejection({
        claims: { username: "123" },
        headers: {
          email: "456@synthetic.test",
          preferredUsername: "123",
        },
        syntheticDomain: "",
        normalizeEmail: lower,
        emailSynthesised: false,
      })
    ).toBeUndefined();
  });
});
