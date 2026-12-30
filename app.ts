const encoder = new TextEncoder();

interface Outcome {
  received: string;
  computed: string;
  tone: 'good' | 'bad';
  reason: string;
}

const find = <T extends Element>(selector: string): T => document.querySelector(selector) as T;

const toHex = (buffer: ArrayBuffer): string =>
  Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, '0')).join('');

const sha256 = async (message: string): Promise<string> =>
  toHex(await crypto.subtle.digest('SHA-256', encoder.encode(message)));

const hmacSha256 = async (key: Uint8Array<ArrayBuffer>, message: string): Promise<string> => {
  const cryptoKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message)));
};

const sent = find<HTMLInputElement>('#sent');
const secret = find<HTMLInputElement>('#secret');
const attacked = find<HTMLInputElement>('#attacked');
const guessed = find<HTMLInputElement>('#guessed');

const hashOutcome = async (forge: boolean): Promise<Outcome> => {
  const original = sent.value;
  const arrived = attacked.value;
  const received = await sha256(forge ? arrived : original);
  const computed = await sha256(arrived);
  const altered = arrived !== original;
  if (received !== computed) {
    return { received, computed, tone: 'good', reason: 'The old hash does not match the new message.' };
  }
  return altered
    ? { received, computed, tone: 'bad', reason: 'Bob accepted a changed message. The attacker needed no secret.' }
    : { received, computed, tone: 'good', reason: 'The message did not change.' };
};

const hmacOutcome = async (forge: boolean): Promise<Outcome | null> => {
  const original = sent.value;
  const arrived = attacked.value;
  const key = secret.value;
  const usedKey = forge ? guessed.value : key;
  if (!key || !usedKey) return null;
  const received = await hmacSha256(encoder.encode(usedKey), forge ? arrived : original);
  const computed = await hmacSha256(encoder.encode(key), arrived);
  const altered = arrived !== original;
  if (received !== computed) {
    const reason = forge
      ? 'Without the secret key, the attacker cannot make the correct tag.'
      : 'The old tag does not match the new message.';
    return { received, computed, tone: 'good', reason };
  }
  return altered
    ? { received, computed, tone: 'bad', reason: 'The attacker has the secret key, so the tag is correct.' }
    : { received, computed, tone: 'good', reason: 'The message did not change.' };
};

const show = (id: 'hash' | 'hmac', outcome: Outcome | null): void => {
  const accepted = outcome !== null && outcome.received === outcome.computed;
  const verdict = find<HTMLElement>(`#${id} .verdict`);
  find(`#${id} .received`).textContent = outcome?.received ?? '';
  find(`#${id} .computed`).textContent = outcome?.computed ?? '';
  find(`#${id} .reason`).textContent = outcome?.reason ?? 'Type a key to see the result.';
  verdict.textContent = outcome === null ? 'NO KEY' : accepted ? 'ACCEPT' : 'REJECT';
  verdict.dataset.tone = outcome?.tone ?? '';
};

let latest = 0;

const render = async (): Promise<void> => {
  const run = ++latest;
  const forge = find<HTMLInputElement>('input[name="attack"]:checked').value === 'forge';
  const [hash, hmac] = await Promise.all([hashOutcome(forge), hmacOutcome(forge)]);
  if (run !== latest) return;
  show('hash', hash);
  show('hmac', hmac);
};

const checkVectors = async (): Promise<void> => {
  const vectors = [
    {
      name: 'HMAC-SHA-256, RFC 4231 test case 1',
      computed: hmacSha256(new Uint8Array(20).fill(0x0b), 'Hi There'),
      expected: 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    },
    {
      name: 'HMAC-SHA-256, RFC 4231 test case 2',
      computed: hmacSha256(encoder.encode('Jefe'), 'what do ya want for nothing?'),
      expected: '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    },
    {
      name: 'HMAC-SHA-256, RFC 4231 test case 6',
      computed: hmacSha256(new Uint8Array(131).fill(0xaa), 'Test Using Larger Than Block-Size Key - Hash Key First'),
      expected: '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
    },
    {
      name: 'SHA-256 of "abc"',
      computed: sha256('abc'),
      expected: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    },
  ];
  for (const { name, computed, expected } of vectors) {
    const item = document.createElement('li');
    item.textContent = `${name}: ${(await computed) === expected ? 'MATCH' : 'NO MATCH'}`;
    find('#vectors').append(item);
  }
};

document.addEventListener('input', () => void render());
void render();
void checkVectors();
