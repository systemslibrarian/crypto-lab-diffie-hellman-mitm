/**
 * Challenge games: the two attacks of this page, written by the student.
 *
 * "relay" is the active attacker of Part 3. The student stands between Alice and Bob, decides
 * which share each of them receives, reads the message that Alice seals and passes it on.
 * "exponent" is the passive attacker of Part 2, who recovers Alice's secret exponent from A.
 *
 * All shares, keys, ciphertexts and the signed-share check come from src/engine.ts. The free
 * methods encrypt() and decrypt() run the page's own AES-GCM code on values that the student
 * passes in, because Python in the page has no AES.
 */

import {
	createBudgetedGame,
	hexString,
	type KitJudgement,
	type StudentGame,
	type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
	authenticatedDeliver,
	decryptMessage,
	diffieHellman,
	discreteLogCost,
	encryptMessage,
	generateIdentity,
	modPow,
	presetById,
	sessionKeyFromSecret,
	type IdentityKey,
	type Sealed,
} from '../engine.ts';

export interface DhGroup {
	readonly p: bigint;
	readonly g: bigint;
}

/**
 * The largest safe primes below 2^52 and 2^34 for which 2 is a primitive root. 52 bits fit into
 * one ordinary number and are too many for baby-step giant-step within the 4 seconds of a game.
 * 34 bits are too many for trying every exponent and few enough for baby-step giant-step.
 */
export const RELAY_GROUP: DhGroup = { p: 4_503_599_627_367_563n, g: 2n };
export const EXPONENT_GROUP: DhGroup = { p: 17_179_867_547n, g: 2n };

/** Relay: Alice and Bob each take one share, and Bob takes one message. */
export const SHARE_CALLS = 1;
export const BOB_CALLS = 1;
/** Relay: info(), encrypt() and decrypt() together. The worked solution needs 3. */
export const FREE_LIMIT = 32;
/** Relay: the message is plain ASCII text of this length. */
export const MESSAGE_BYTES = 40;
/** Relay: the longest message or answer that the game reads. */
export const DATA_LIMIT = 1024;
/** Exponent: free calls to info(), and the width of the answer. */
export const INFO_LIMIT = 8;
export const EXPONENT_BYTES = 5;

const IV_BYTES = 12;
const TAG_BYTES = 16;

/** Everything a relay game keeps secret until the answer is judged. */
export interface RelayState {
	readonly a: bigint;
	readonly b: bigint;
	readonly message: string;
	/** Alice's signing key. Only the signed-share check of Part 4 uses it. */
	readonly alice: IdentityKey;
}

/** What Alice and Bob received in one game. */
export interface Delivery {
	readonly toAlice: bigint;
	readonly toBob: bigint;
	/** undefined: Bob got no message. null: his key did not open it. */
	readonly bobReads: string | null | undefined;
}

export interface RelayEvaluation {
	/** The returned bytes are exactly the message Alice wrote. */
	readonly messageRead: boolean;
	/** Bob's own key opened the message he got, and it is exactly the text Alice wrote. */
	readonly bobAccepted: boolean;
	/** The signed-share check of Part 4 refuses the share that Bob got. */
	readonly signatureCheckRefuses: boolean;
	readonly won: boolean;
}

export interface ExponentEvaluation {
	readonly x: bigint;
	/** g^x mod p is A. This is also true for a + (p - 1), a + 2(p - 1) and so on. */
	readonly opensExchange: boolean;
	/** The number is the exponent that Alice chose. */
	readonly won: boolean;
}

// ---------- what is new in every game ----------------------------------------

/** A secret exponent from 1 to p - 2. Every value is equally likely. */
export function randomExponent(p: bigint): bigint {
	const spareBits = 56n - BigInt(p.toString(2).length);
	for (;;) {
		const bytes = crypto.getRandomValues(new Uint8Array(7));
		const value = BigInt(`0x${hexString(bytes)}`) >> spareBits;
		if (value >= 1n && value <= p - 2n) return value;
	}
}

/** New exponents, a message that nobody can guess (64 random bits) and a new signing key. */
export async function newRelayState(): Promise<RelayState> {
	const code = crypto.getRandomValues(new Uint8Array(8));
	return {
		a: randomExponent(RELAY_GROUP.p),
		b: randomExponent(RELAY_GROUP.p),
		message: `Pay Bob $100, reference ${hexString(code)}`,
		alice: await generateIdentity('Alice'),
	};
}

// ---------- Alice and Bob ----------------------------------------------------

/** The share that arrived gives a key, exactly as in Part 3: (share)^exponent mod p. */
const keyFrom = (share: bigint, exponent: bigint): Promise<CryptoKey> =>
	sessionKeyFromSecret(modPow(share, exponent, RELAY_GROUP.p));

/** Alice seals her message under the key she computes from the share she received. */
export async function aliceSeals(state: RelayState, toAlice: bigint): Promise<Sealed> {
	return encryptMessage(await keyFrom(toAlice, state.a), state.message);
}

/** Bob opens a message with the key he computes from the share he received. */
export async function bobOpens(state: RelayState, toBob: bigint, sealed: Sealed): Promise<string | null> {
	return decryptMessage(await keyFrom(toBob, state.b), sealed);
}

// ---------- who wins ---------------------------------------------------------

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** State each part of the relay's win rule on its own. */
export async function evaluateRelay(
	answer: Uint8Array,
	state: RelayState,
	delivery: Delivery | null,
): Promise<RelayEvaluation> {
	const { A, B } = diffieHellman(RELAY_GROUP.p, RELAY_GROUP.g, state.a, state.b);
	const messageRead = hexString(answer) === hexString(utf8(state.message));
	const bobAccepted = delivery !== null && delivery.bobReads === state.message;
	const signatureCheckRefuses = delivery !== null
		&& !(await authenticatedDeliver(state.alice, A, B, delivery.toBob)).accepted;
	return {
		messageRead,
		bobAccepted,
		signatureCheckRefuses,
		won: messageRead && bobAccepted && signatureCheckRefuses,
	};
}

/** Say what happened in plain words, and name the first part of the win rule that failed. */
export function explainRelay(
	result: RelayEvaluation,
	answer: Uint8Array,
	state: RelayState,
	delivery: Delivery | null,
): { readonly title: string; readonly detail: string } {
	if (delivery === null) {
		return {
			title: 'Alice and Bob got no shares',
			detail: 'Call oracle.send_shares once in every game. Alice writes her message only after she has a share.',
		};
	}
	if (!result.messageRead) {
		const { A, B } = diffieHellman(RELAY_GROUP.p, RELAY_GROUP.g, state.a, state.b);
		const honest = delivery.toAlice === B && delivery.toBob === A;
		return {
			title: 'This is not the message Alice wrote',
			detail: [
				answer.length === 0
					? 'Your program returned no bytes. oracle.decrypt gives b"" when the key does not open the message.'
					: `Your program returned ${byteCount(answer.length)}, and they differ from her text.`,
				...(honest ? ['You passed on the real shares, so only Alice and Bob can compute the key.'] : []),
			].join(' '),
		};
	}
	if (!result.bobAccepted) {
		return {
			title: 'Bob did not get the message',
			detail: delivery.bobReads === undefined
				? 'You read it, but Bob is still waiting. Call oracle.send_to_bob once in every game.'
				: delivery.bobReads === null
					? 'You read it, but Bob’s key does not open what you sent him.'
					: 'You read it, but Bob opened a different text. Pass on exactly what Alice wrote.',
		};
	}
	if (!result.signatureCheckRefuses) {
		return {
			title: 'The signed-share check accepts this share',
			detail: 'You gave Bob the real share of Alice, so her signature is valid for it. A win needs a relay that the signed-share check of Part 4 stops.',
		};
	}
	return {
		title: 'You read the message and Bob noticed nothing',
		detail: `Alice wrote: “${state.message}”. Bob opened exactly this text with his own key. The signed-share check of Part 4 refuses the share that you gave Bob, so this relay fails when Alice signs.`,
	};
}

/** Compare the returned number with Alice's exponent, and check g^x mod p as Part 2 does. */
export function evaluateExponent(answer: Uint8Array, a: bigint): ExponentEvaluation {
	const { p, g } = EXPONENT_GROUP;
	const x = BigInt(`0x${hexString(answer)}`);
	return { x, opensExchange: modPow(g, x, p) === modPow(g, a, p), won: x === a };
}

export function explainExponent(
	{ x, opensExchange, won }: ExponentEvaluation,
	a: bigint,
): { readonly title: string; readonly detail: string } {
	const { p, g } = EXPONENT_GROUP;
	if (won) {
		const realCost = Math.round(discreteLogCost(presetById('real').p).approxLog2Steps);
		return {
			title: 'You found Alice’s exponent',
			detail: `a = ${a}, and ${g}^a mod p is the share A that she sent. For the 2048-bit group of Part 2, baby-step giant-step would need about 2^${realCost} steps.`,
		};
	}
	return {
		title: 'This is not Alice’s exponent',
		detail: opensExchange
			? `Your number x = ${x} gives A, but Alice chose a number from 1 to p − 2. Take your number mod p − 1.`
			: `Your number is x = ${x}, and ${g}^x mod p is ${modPow(g, x, p)}. Alice sent A = ${modPow(g, a, p)}.`,
	};
}

// ---------- reading what the student sends -----------------------------------

const byteCount = (count: number): string => `${count} ${count === 1 ? 'byte' : 'bytes'}`;

function describe(value: unknown): string {
	if (value instanceof Uint8Array) return byteCount(value.length);
	if (Array.isArray(value)) return `a list of ${value.length} values`;
	if (typeof value === 'string') return 'text (str)';
	if (typeof value === 'number') return `the number ${value}`;
	if (typeof value === 'object' && value !== null) return 'a dictionary';
	if (value === true || value === false) return value ? 'True' : 'False';
	return 'None';
}

/** oracle.x() arrives as an empty list, and several arguments arrive as one list. */
function readArguments(argument: unknown, method: string, names: readonly string[]): unknown[] {
	if (Array.isArray(argument) && argument.length === names.length) return argument;
	throw new Error(names.length === 0
		? `Call oracle.${method}() with nothing between the parentheses.`
		: `Call oracle.${method}(${names.join(', ')}) with exactly these ${names.length} values.`);
}

/** A whole number from `low` to p - `low`. */
function readNumber(value: unknown, name: string, low: bigint): bigint {
	if (typeof value === 'number' && Number.isSafeInteger(value)) {
		const number = BigInt(value);
		if (number >= low && number <= RELAY_GROUP.p - low) return number;
	}
	throw new Error(`${name} must be a whole number from ${low} to p − ${low}, but it is ${describe(value)}.`);
}

function readData(value: unknown, name: string, least: number, most: number): Uint8Array {
	if (value instanceof Uint8Array && value.length >= least && value.length <= most) return value;
	const size = least === most ? `${least}` : `${least} to ${most}`;
	throw new Error(`${name} must be ${size} bytes, but it is ${describe(value)}.`);
}

function readSealed(iv: unknown, ciphertext: unknown): Sealed {
	return {
		ivHex: hexString(readData(iv, 'iv', IV_BYTES, IV_BYTES)),
		ctHex: hexString(readData(ciphertext, 'ciphertext', TAG_BYTES, DATA_LIMIT + TAG_BYTES)),
	};
}

const fromHex = (hex: string): Uint8Array =>
	Uint8Array.from({ length: hex.length / 2 }, (_, index) => parseInt(hex.slice(2 * index, 2 * index + 2), 16));

const sealedToWire = ({ ivHex, ctHex }: Sealed): WireValue => ({ iv: fromHex(ivHex), ciphertext: fromHex(ctHex) });

function readMessage(raw: unknown): Uint8Array {
	if (raw instanceof Uint8Array && raw.length <= DATA_LIMIT) return raw;
	throw new Error(`recover(oracle) must return the message as bytes (at most ${DATA_LIMIT} bytes), but it returned ${describe(raw)}. Return the value from oracle.decrypt without changing it.`);
}

function readExponent(raw: unknown): Uint8Array {
	if (raw instanceof Uint8Array && raw.length === EXPONENT_BYTES) return raw;
	throw new Error(`recover(oracle) must return the exponent as exactly ${EXPONENT_BYTES} bytes, but it returned ${describe(raw)}. Write a.to_bytes(${EXPONENT_BYTES}, "big").`);
}

// ---------- the two games ----------------------------------------------------

/** Free methods. They use only the values that the student passes in. */
const helpers = {
	async decrypt(argument: unknown): Promise<WireValue> {
		const [shared, iv, ciphertext] = readArguments(argument, 'decrypt', ['shared_value', 'iv', 'ciphertext']);
		const secret = readNumber(shared, 'shared_value', 1n);
		const sealed = readSealed(iv, ciphertext);
		const text = await decryptMessage(await sessionKeyFromSecret(secret), sealed);
		return utf8(text ?? ''); // null means that this key does not open the message.
	},
	async encrypt(argument: unknown): Promise<WireValue> {
		const [shared, message] = readArguments(argument, 'encrypt', ['shared_value', 'message']);
		const secret = readNumber(shared, 'shared_value', 1n);
		const data = readData(message, 'message', 0, DATA_LIMIT);
		let text: string;
		try {
			text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
		} catch {
			throw new Error('message must be text as bytes, for example the value from oracle.decrypt. These bytes are not text.');
		}
		return sealedToWire(await encryptMessage(await sessionKeyFromSecret(secret), text));
	},
};

export interface RelayOptions {
	/** Fixed values for tests. Real games always make new ones. */
	readonly state?: RelayState;
}

/** One fresh man-in-the-middle game for the browser Challenge. */
export async function createRelayGame(options: RelayOptions = {}): Promise<StudentGame<Uint8Array>> {
	const state = options.state ?? await newRelayState();
	const { p, g } = RELAY_GROUP;
	const { A, B } = diffieHellman(p, g, state.a, state.b);
	let delivery: Delivery | null = null;

	return createBudgetedGame<Uint8Array>({
		budget: SHARE_CALLS + BOB_CALLS,
		publicLimit: FREE_LIMIT,
		methods: {
			info: {
				counted: false,
				run(argument: unknown): WireValue {
					readArguments(argument, 'info', []);
					return { p: Number(p), g: Number(g), A: Number(A), B: Number(B) };
				},
			},
			send_shares: {
				counted: true,
				async run(argument: unknown): Promise<WireValue> {
					if (delivery !== null) throw new Error('Alice and Bob already have their shares. Call oracle.send_shares once per game.');
					const [first, second] = readArguments(argument, 'send_shares', ['to_alice', 'to_bob']);
					const toAlice = readNumber(first, 'to_alice', 2n);
					const toBob = readNumber(second, 'to_bob', 2n);
					delivery = { toAlice, toBob, bobReads: undefined };
					return sealedToWire(await aliceSeals(state, toAlice));
				},
			},
			decrypt: { counted: false, run: helpers.decrypt },
			encrypt: { counted: false, run: helpers.encrypt },
			send_to_bob: {
				counted: true,
				async run(argument: unknown): Promise<WireValue> {
					if (delivery === null) throw new Error('Bob has no share yet. Call oracle.send_shares before oracle.send_to_bob.');
					if (delivery.bobReads !== undefined) throw new Error('Bob already has a message. Call oracle.send_to_bob once per game.');
					const [iv, ciphertext] = readArguments(argument, 'send_to_bob', ['iv', 'ciphertext']);
					const bobReads = await bobOpens(state, delivery.toBob, readSealed(iv, ciphertext));
					delivery = { ...delivery, bobReads };
					return bobReads !== null;
				},
			},
		},
		parseResult: readMessage,
		async judge(answer: Uint8Array): Promise<KitJudgement> {
			const result = await evaluateRelay(answer, state, delivery);
			return {
				won: result.won,
				...explainRelay(result, answer, state, delivery),
				record: {
					exercise: 'relay',
					alice_wrote: state.message,
					returned_hex: hexString(answer),
					share_of_alice: Number(A),
					share_of_bob: Number(B),
					share_given_to_alice: delivery === null ? null : Number(delivery.toAlice),
					share_given_to_bob: delivery === null ? null : Number(delivery.toBob),
					bob_read: delivery?.bobReads ?? null,
					message_read: result.messageRead,
					bob_accepted: result.bobAccepted,
					signature_check_refuses: result.signatureCheckRefuses,
				},
			};
		},
	});
}

export interface ExponentOptions {
	/** A fixed exponent for tests. Real games always choose a new one. */
	readonly a?: bigint;
}

/** One fresh discrete-log game for the browser Challenge. */
export function createExponentGame(options: ExponentOptions = {}): StudentGame<Uint8Array> {
	const { p, g } = EXPONENT_GROUP;
	const a = options.a ?? randomExponent(p);
	const A = modPow(g, a, p);

	return createBudgetedGame<Uint8Array>({
		budget: 0,
		publicLimit: INFO_LIMIT,
		methods: {
			info: {
				counted: false,
				run(argument: unknown): WireValue {
					readArguments(argument, 'info', []);
					return { p: Number(p), g: Number(g), A: Number(A) };
				},
			},
		},
		parseResult: readExponent,
		judge(answer: Uint8Array): KitJudgement {
			const result = evaluateExponent(answer, a);
			return {
				won: result.won,
				...explainExponent(result, a),
				record: {
					exercise: 'exponent',
					A: Number(A),
					exponent_of_alice: Number(a),
					returned_number: Number(result.x),
					gives_A: result.opensExchange,
					is_exponent_of_alice: result.won,
				},
			};
		},
	});
}
