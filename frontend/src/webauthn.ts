// Passkeys: conversion between the JSON of the API (base64url) and the browser's WebAuthn objects.
// PublicKeyCredential.parseCreationOptionsFromJSON / toJSON are not available everywhere yet.

type Json = Record<string, unknown>;

function decode(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
}

function encode(b: ArrayBuffer): string {
  let bin = "";
  for (const x of new Uint8Array(b)) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const descriptors = (list: unknown) =>
  ((list as { id: string }[] | undefined) ?? []).map((c) => ({ type: "public-key" as const, id: decode(c.id) }));

/** Why passkeys cannot be used on this page, or null if they can. */
export function passkeyBlocker(): "insecure" | "address" | "unsupported" | null {
  if (!window.isSecureContext) return "insecure";
  if (/^[\d.]+$/.test(location.hostname) || location.hostname.startsWith("[")) return "address";
  return "PublicKeyCredential" in window ? null : "unsupported";
}

export async function createPasskey(options: Json): Promise<Json> {
  const user = options.user as { id: string; name: string; displayName: string };
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...(options as unknown as PublicKeyCredentialCreationOptions),
      challenge: decode(options.challenge as string),
      user: { ...user, id: decode(user.id) },
      excludeCredentials: descriptors(options.excludeCredentials),
    },
  })) as PublicKeyCredential;
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id, rawId: encode(cred.rawId), type: cred.type,
    response: { clientDataJSON: encode(r.clientDataJSON), attestationObject: encode(r.attestationObject) },
  };
}

export async function getPasskey(options: Json): Promise<Json> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...(options as unknown as PublicKeyCredentialRequestOptions),
      challenge: decode(options.challenge as string),
      allowCredentials: descriptors(options.allowCredentials),
    },
  })) as PublicKeyCredential;
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id, rawId: encode(cred.rawId), type: cred.type,
    response: {
      clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData),
      signature: encode(r.signature), userHandle: r.userHandle ? encode(r.userHandle) : null,
    },
  };
}
