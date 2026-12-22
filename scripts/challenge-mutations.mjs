/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/dh-attacks.ts';
export const testFile = 'src/challenge/dh-attacks.test.ts';

const contract = 'pins the groups, the limits, the methods and the public values that info() gives';
const published = 'agrees with GMP, OpenSSL, RFC 5114 and the NIST vector';
const attack = 'relay is won with two shares of your own, and never with the real shares';
const fresh = 'makes new exponents, a new message and a new signing key for every game';
const uniform = 'draws every exponent from 1 to p - 2 with the same chance';
const relayRule = 'relay needs the message, a text that Bob opens and a refused signature, each on its own';
const keys = 'Alice and Bob compute their keys from the share that each of them received';
const exponentRule = 'exponent needs the number that Alice chose, not only a number that gives A';
const words = 'names the first thing that went wrong in plain words';
const misuse = 'stops the game on wrong shares, wrong lengths, wrong types and a wrong number of arguments';
const limits = 'stops the game at a second delivery, at too many free calls and at an answer of a wrong type';
const record = 'records what happened after the game';

const win = 'won: messageRead && bobAccepted && signatureCheckRefuses,';
const read = 'const messageRead = hexString(answer) === hexString(utf8(state.message));';
const accepted = 'const bobAccepted = delivery !== null && delivery.bobReads === state.message;';
const signed = '&& !(await authenticatedDeliver(state.alice, A, B, delivery.toBob)).accepted;';
const found = 'opensExchange: modPow(g, x, p) === modPow(g, a, p), won: x === a };';
const relayInfo = 'return { p: Number(p), g: Number(g), A: Number(A), B: Number(B) };';
const exponentInfo = 'return { p: Number(p), g: Number(g), A: Number(A) };';
const range = 'if (value >= 1n && value <= p - 2n) return value;';
const state = 'const state = options.state ?? await newRelayState();';
const number = 'if (number >= low && number <= RELAY_GROUP.p - low) return number;';
const data = 'if (value instanceof Uint8Array && value.length >= least && value.length <= most) return value;';
const answerRule = 'if (raw instanceof Uint8Array && raw.length <= DATA_LIMIT) return raw;';
const exponentWidth = 'if (raw instanceof Uint8Array && raw.length === EXPONENT_BYTES) return raw;';

export const mutations = [
  // The three parts of the relay's win rule, each loosened and each left out of the win.
  { name: 'any answer with the right length counts as the message', owner: relayRule,
    before: read, after: 'const messageRead = answer.length === utf8(state.message).length;' },
  { name: 'Bob may open any text', owner: relayRule,
    before: accepted, after: "const bobAccepted = delivery !== null && typeof delivery.bobReads === 'string';" },
  { name: 'Bob needs no message', owner: relayRule,
    before: accepted, after: 'const bobAccepted = delivery !== null;' },
  { name: 'the signature check refuses every share', owner: relayRule,
    before: signed, after: '&& state.alice !== null;' },
  { name: 'the signature check looks at the share that Alice got', owner: relayRule,
    before: signed, after: signed.replace('delivery.toBob', 'delivery.toAlice') },
  { name: 'the message is dropped from the win', owner: relayRule,
    before: win, after: 'won: bobAccepted && signatureCheckRefuses,' },
  { name: 'Bob is dropped from the win', owner: relayRule,
    before: win, after: 'won: messageRead && signatureCheckRefuses,' },
  { name: 'the signature check is dropped from the win', owner: relayRule,
    before: win, after: 'won: messageRead && bobAccepted,' },

  // The exponent's win rule.
  { name: 'every number that gives A wins', owner: exponentRule,
    before: found, after: found.replace('won: x === a', 'won: modPow(g, x, p) === modPow(g, a, p)') },
  { name: 'every number wins', owner: exponentRule,
    before: found, after: found.replace('won: x === a', 'won: x >= 0n') },
  { name: 'a number that gives A is not noticed', owner: words,
    before: found, after: found.replace('modPow(g, x, p) === modPow(g, a, p)', 'x === a') },

  // What Alice and Bob do.
  { name: 'Alice uses the share of Bob and not the share she got', owner: keys,
    before: 'encryptMessage(await keyFrom(toAlice, state.a), state.message)',
    after: 'encryptMessage(await keyFrom(modPow(RELAY_GROUP.g, state.b, RELAY_GROUP.p) + 0n * toAlice, state.a), state.message)' },
  { name: 'Bob uses the exponent of Alice', owner: keys,
    before: 'decryptMessage(await keyFrom(toBob, state.b), sealed)',
    after: 'decryptMessage(await keyFrom(toBob, state.a), sealed)' },
  { name: 'Bob gets the share that was meant for Alice', owner: attack,
    before: 'delivery = { toAlice, toBob, bobReads: undefined };',
    after: 'delivery = { toAlice, toBob: toAlice, bobReads: undefined };' },

  // What is new in every game.
  { name: 'every relay game is the same', owner: fresh,
    before: state, after: 'const state = options.state ?? await ((globalThis as { same?: Promise<RelayState> }).same ??= newRelayState());' },
  { name: 'every message is the same', owner: fresh,
    before: 'const code = crypto.getRandomValues(new Uint8Array(8));', after: 'const code = new Uint8Array(8);' },
  { name: 'the message is short enough to guess', owner: fresh,
    before: 'const code = crypto.getRandomValues(new Uint8Array(8));',
    after: 'const code = crypto.getRandomValues(new Uint8Array(2));' },
  { name: 'Alice always has the same exponent', owner: fresh,
    before: 'a: randomExponent(RELAY_GROUP.p),', after: 'a: 5n,' },
  { name: 'Bob always has the same exponent', owner: fresh,
    before: 'b: randomExponent(RELAY_GROUP.p),', after: 'b: 5n,' },
  { name: 'Alice always has the same signing key', owner: fresh,
    before: "alice: await generateIdentity('Alice'),",
    after: "alice: await ((globalThis as { key?: Promise<IdentityKey> }).key ??= generateIdentity('Alice'))," },
  { name: 'the exponent game always has the same exponent', owner: fresh,
    before: 'const a = options.a ?? randomExponent(p);', after: 'const a = options.a ?? 5n;' },
  { name: 'the exponent 0 is possible', owner: uniform,
    before: range, after: range.replace('value >= 1n && ', '') },
  { name: 'the exponent p - 1 is possible', owner: uniform,
    before: range, after: range.replace('p - 2n', 'p - 1n') },
  { name: 'large exponents never occur', owner: uniform,
    before: 'const spareBits = 56n - BigInt(p.toString(2).length);',
    after: 'const spareBits = 57n - BigInt(p.toString(2).length);' },

  // The numbers on the page, and that the limits are enforced.
  { name: 'the relay uses another prime', owner: contract,
    before: 'p: 4_503_599_627_367_563n', after: 'p: 4_503_599_627_367_559n' },
  { name: 'the exponent game uses another prime', owner: contract,
    before: 'p: 17_179_867_547n', after: 'p: 17_179_867_543n' },
  { name: 'the page allows a second pair of shares', owner: contract,
    before: 'export const SHARE_CALLS = 1;', after: 'export const SHARE_CALLS = 2;' },
  { name: 'the page allows a second message to Bob', owner: contract,
    before: 'export const BOB_CALLS = 1;', after: 'export const BOB_CALLS = 2;' },
  { name: 'the page allows more free calls', owner: contract,
    before: 'export const FREE_LIMIT = 32;', after: 'export const FREE_LIMIT = 33;' },
  { name: 'the page allows more calls to info() in the exponent game', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'the page names a wrong message length', owner: contract,
    before: 'export const MESSAGE_BYTES = 40;', after: 'export const MESSAGE_BYTES = 41;' },
  { name: 'the page allows longer messages', owner: contract,
    before: 'export const DATA_LIMIT = 1024;', after: 'export const DATA_LIMIT = 1025;' },
  { name: 'Alice and Bob take new shares again and again', owner: limits,
    before: 'if (delivery !== null) throw', after: 'if (false && delivery !== null) throw' },
  { name: 'Bob takes a message before he has a share', owner: limits,
    before: 'if (delivery === null) throw', after: 'if (delivery === null) return false;\n\t\t\t\t\tif (delivery === null) throw' },
  { name: 'the call budget is not enforced', owner: limits,
    before: 'budget: SHARE_CALLS + BOB_CALLS,', after: 'budget: SHARE_CALLS + BOB_CALLS + 1,' },
  { name: 'the free call limit is not enforced', owner: limits,
    before: 'publicLimit: FREE_LIMIT,', after: 'publicLimit: FREE_LIMIT + 1,' },
  { name: 'the info() limit of the exponent game is not enforced', owner: limits,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: INFO_LIMIT + 1,' },

  // The values that info() gives.
  { name: 'info() mixes up the two shares', owner: contract,
    before: relayInfo, after: relayInfo.replace('A: Number(A), B: Number(B)', 'A: Number(B), B: Number(A)') },
  { name: 'info() gives away the exponent of Alice', owner: contract,
    before: relayInfo, after: relayInfo.replace(' };', ', a: Number(state.a) };') },
  { name: 'info() gives a wrong share in the exponent game', owner: contract,
    before: exponentInfo, after: exponentInfo.replace('Number(A)', 'Number(A + 1n)') },
  { name: 'info() gives away the answer in the exponent game', owner: contract,
    before: exponentInfo, after: exponentInfo.replace(' };', ', a: Number(a) };') },

  // The free methods.
  { name: 'decrypt() refuses every message', owner: published,
    before: "return utf8(text ?? '');", after: "return utf8(text === null ? '' : '');" },
  { name: 'encrypt() changes a text that starts with U+FEFF', owner: misuse,
    before: 'ignoreBOM: true', after: 'ignoreBOM: false' },
  { name: 'encrypt() repairs bytes that are not text', owner: misuse,
    before: 'fatal: true', after: 'fatal: false' },

  // Wrong input must be an error, never a loss or a win.
  { name: 'the smallest number is not checked', owner: misuse,
    before: number, after: number.replace('number >= low && ', '') },
  { name: 'the largest number is not checked', owner: misuse,
    before: number, after: number.replace(' && number <= RELAY_GROUP.p - low', '') },
  { name: 'the share 1 is allowed for Alice', owner: misuse,
    before: "readNumber(first, 'to_alice', 2n)", after: "readNumber(first, 'to_alice', 1n)" },
  { name: 'the share 1 is allowed for Bob', owner: misuse,
    before: "readNumber(second, 'to_bob', 2n)", after: "readNumber(second, 'to_bob', 1n)" },
  { name: 'short data is accepted', owner: misuse,
    before: data, after: data.replace('value.length >= least && ', '') },
  { name: 'long data is accepted', owner: misuse,
    before: data, after: data.replace(' && value.length <= most', '') },
  { name: 'any number of arguments is accepted', owner: misuse,
    before: 'if (Array.isArray(argument) && argument.length === names.length) return argument;',
    after: 'if (Array.isArray(argument)) return argument;' },
  { name: 'text is quietly turned into bytes', owner: limits,
    before: answerRule, after: `if (typeof raw === 'string') return utf8(raw);\n\t${answerRule}` },
  { name: 'an answer of any length is read', owner: limits,
    before: answerRule, after: 'if (raw instanceof Uint8Array) return raw;' },
  { name: 'an exponent of any width is read', owner: limits,
    before: exponentWidth, after: 'if (raw instanceof Uint8Array) return raw;' },

  // The free methods read the shared value as strictly as the shares.
  { name: 'decrypt() accepts the shared value 0', owner: misuse,
    before: "'decrypt', ['shared_value', 'iv', 'ciphertext']);\n\t\tconst secret = readNumber(shared, 'shared_value', 1n);",
    after: "'decrypt', ['shared_value', 'iv', 'ciphertext']);\n\t\tconst secret = readNumber(shared, 'shared_value', 0n);" },
  { name: 'encrypt() accepts the shared value 0', owner: misuse,
    before: "'encrypt', ['shared_value', 'message']);\n\t\tconst secret = readNumber(shared, 'shared_value', 1n);",
    after: "'encrypt', ['shared_value', 'message']);\n\t\tconst secret = readNumber(shared, 'shared_value', 0n);" },

  // The words in the errors and results.
  { name: 'one byte is called 1 bytes', owner: words,
    before: "const byteCount = (count: number): string => `${count} ${count === 1 ? 'byte' : 'bytes'}`;",
    after: "const byteCount = (count: number): string => `${count} bytes`;" },
  { name: 'True is described as None', owner: misuse,
    before: "if (value === true || value === false) return value ? 'True' : 'False';", after: '' },
  { name: 'passing on the real shares is not explained', owner: words,
    before: 'const honest = delivery.toAlice === B && delivery.toBob === A;', after: 'const honest = false;' },

  // The record after the game.
  { name: 'the record leaves out what Bob read', owner: record,
    before: 'bob_read: delivery?.bobReads ?? null,', after: 'bob_read: null,' },
  { name: 'the record names a wrong exponent', owner: record,
    before: 'exponent_of_alice: Number(a),', after: 'exponent_of_alice: Number(a + 1n),' },
];
