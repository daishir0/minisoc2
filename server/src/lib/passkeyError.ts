// Turn a WebAuthn ceremony failure into a specific, actionable message. @simplewebauthn/browser throws a
// WebAuthnError carrying a `.code` (e.g. ERROR_CEREMONY_ABORTED, ERROR_INVALID_RP_ID, ERROR_PASSKEY_NOT_
// SUPPORTED) and often a `.cause` DOMException; raw browsers throw a DOMException (NotAllowedError, …). We
// surface name + code + message so a failure can actually be diagnosed instead of being hidden as "cancelled".
export function passkeyError(e: unknown, verb: '登録' | '認証' | string): string {
  const a = e as { name?: string; message?: string; code?: string; cause?: { name?: string; message?: string } };
  const name = a?.name || 'Error';
  const code = a?.code ? `/${a.code}` : '';
  const cause = a?.cause?.name && a.cause.name !== name ? `/cause:${a.cause.name}` : '';
  const msg = a?.message || '';
  const tag = `（${name}${code}${cause}）`;
  if (name === 'NotAllowedError' || name === 'AbortError' || /ABORTED|TIMED_OUT/i.test(a?.code ?? '')) {
    return `${verb}がキャンセル／タイムアウトしました${tag}。端末のパスキー入力（指紋・顔・PIN・セキュリティキー）を最後まで完了してください。${msg ? ' 詳細: ' + msg : ''}`;
  }
  if (/RP_ID/i.test(a?.code ?? '') || name === 'SecurityError') {
    return `${verb}できません：アクセス中のドメインとパスキー設定(RP ID)が一致していません${tag}。${msg}`;
  }
  if (/NOT_SUPPORTED/i.test(a?.code ?? '')) {
    return `この端末／ブラウザはパスキー${verb}に対応していません${tag}。${msg}`;
  }
  return `${verb}に失敗しました${tag}${msg ? ' — ' + msg : ''}`;
}
