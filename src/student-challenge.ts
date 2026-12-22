import 'crypto-lab-hidden-bit/experiments/style.css';
import {
	mountStudentWorkspace,
	type StudentExercise,
	type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import exponentSolution from '../python/solutions/exponent.py?raw';
import relaySolution from '../python/solutions/relay.py?raw';
import exponentStarter from '../python/starters/exponent.py?raw';
import relayStarter from '../python/starters/relay.py?raw';
import {
	DATA_LIMIT,
	EXPONENT_BYTES,
	EXPONENT_GROUP,
	FREE_LIMIT,
	INFO_LIMIT,
	MESSAGE_BYTES,
	RELAY_GROUP,
	createExponentGame,
	createRelayGame,
} from './challenge/dh-attacks.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const RELAY_API =
	'def recover(oracle) -> bytes. The methods are info(), send_shares(to_alice, to_bob), decrypt(shared_value, iv, ciphertext), encrypt(shared_value, message) and send_to_bob(iv, ciphertext). The text above says what each one gives you.';
const EXPONENT_API =
	'def recover(oracle) -> bytes. The only method is info(). It gives you a dictionary with the whole numbers p, g and A.';

const bits = (p: bigint): number => p.toString(2).length;

export const relay: StudentExercise<Uint8Array> = {
	id: 'dh-relay',
	label: 'Read Alice’s message and pass it on (active attacker)',
	description:
		'You are Mallory from Part 3. You decide which share Alice receives and which share Bob receives. A share is the public value that each side sends, such as A or B.',
	inputHint: `Return Alice’s message as bytes, exactly as oracle.decrypt gives it to you. It is ${MESSAGE_BYTES} bytes of plain text, so you can print it and read it.`,
	apiHint: RELAY_API,
	metric: {
		kind: 'recovery',
		explanation:
			'Success is the fraction of fresh games you won. A game counts as won only when you return exactly the message Alice wrote, Bob opens the same text with his own key, and the signed-share check of Part 4 refuses the share you gave Bob. The result is about the exchange on this page, in which nobody checks who sent a share. It says nothing about a real protocol such as TLS.',
	},
	card: {
		construction: `The exchange from Part 3 with a fixed ${bits(RELAY_GROUP.p)}-bit prime p and g = ${RELAY_GROUP.g}. Alice sends A = g^a mod p and Bob sends B = g^b mod p. Each side raises the share it receives to its own secret exponent. The result is the shared value (the page above calls it the shared secret), and it gives the AES key for the message.`,
		game: 'Both shares reach you first. Send one number to Alice and one number to Bob. Alice then seals (encrypts) one message for Bob with her key, and it also reaches you first. Return the text of this message, and send Bob a message that he can open and that has exactly the same text.',
		budget: `You can call oracle.send_shares once and oracle.send_to_bob once per game. The other methods are free, up to ${FREE_LIMIT} calls per game together. You get one answer per game.`,
		predict:
			'Before you run anything, decide how many different keys are in use after your attack, and who knows each of them.',
		notes: [
			'oracle.info() gives you a dictionary with the whole numbers p, g, A and B.',
			'oracle.send_shares(to_alice, to_bob) gives each side a share. A share is a whole number from 2 to p − 2. You get Alice’s sealed message: a dictionary with iv and ciphertext, both bytes.',
			'oracle.decrypt(shared_value, iv, ciphertext) gives you the message, or b"" when the key of this shared value does not open it.',
			'oracle.encrypt(shared_value, message) seals a message with the key of this shared value. You get a dictionary with a new iv and the ciphertext.',
			'oracle.send_to_bob(iv, ciphertext) gives you True when Bob’s key opens the message, and False when it does not.',
			`A shared value is a whole number from 1 to p − 1. A message has at most ${DATA_LIMIT} bytes. In Python, pow(g, x, p) computes g^x mod p.`,
			'The signed-share check of Part 4 is not used while you play. After the game it looks at the share you gave Bob. It accepts only the real share of Alice.',
		],
		links: [
			{ href: 'https://doi.org/10.1109/tit.1976.1055638', label: 'Diffie and Hellman, New directions in cryptography (1976)' },
			{ href: 'https://doi.org/10.1007/978-3-540-45146-4_24', label: 'Krawczyk, SIGMA: the SIGn-and-MAc approach to authenticated Diffie-Hellman and its use in the IKE protocols (2003)' },
		],
	},
	starter: UNUSED_JAVASCRIPT,
	python: { starter: relayStarter, apiHint: RELAY_API },
	worked: {
		source: UNUSED_JAVASCRIPT,
		pythonSource: relaySolution,
		title: 'Make one key with Alice and another key with Bob',
		prediction: 'Every fresh game is won: 100% success.',
		explanation:
			'The program chooses two secret exponents of its own and gives each side a share made from one of them. So it shares one value with Alice and another value with Bob. It opens the message with the first key, seals the same text with the second key, and Bob sees nothing unusual. It never learns the exponents a and b, and a larger prime would not stop it. The fixed version is the signed-share check of Part 4: Alice signs the two real shares, and Bob checks the signature with a key of Alice that he already trusts. The share that Mallory gave Bob is not the share that Alice signed, so Bob stops. Mallory could pass on the real share of Alice, but then she cannot compute Bob’s key.',
	},
	createGame: () => createRelayGame(),
};

export const exponent: StudentExercise<Uint8Array> = {
	id: 'dh-exponent',
	label: 'Find Alice’s secret exponent (passive attacker)',
	description:
		'You are Eve from Part 2. You only read what Alice sends. Finding a from A = g^a mod p is called the discrete logarithm problem.',
	inputHint: `Return the exponent as exactly ${EXPONENT_BYTES} bytes, highest byte first: a.to_bytes(${EXPONENT_BYTES}, "big").`,
	apiHint: EXPONENT_API,
	metric: {
		kind: 'recovery',
		explanation:
			'Success is the fraction of fresh games you won. A game counts as won only when you return the exponent that Alice chose. The result is about a very small prime. It does not tell you how strong a real 2048-bit group is.',
	},
	card: {
		construction: `Alice’s half of the exchange from Part 2 with a fixed ${bits(EXPONENT_GROUP.p)}-bit prime p and g = ${EXPONENT_GROUP.g}. She chooses a secret exponent a from 1 to p − 2 and sends A = g^a mod p. For this p and g, every exponent in this range gives a different A.`,
		game: 'Find the exponent a that belongs to A.',
		budget: `oracle.info() gives you p, g and A. It is free, up to ${INFO_LIMIT} calls per game. You get one answer per game, and your program may use 4 seconds for it.`,
		predict:
			'Before you run anything, estimate how many multiplications a loop over all exponents needs. Then estimate how many the method behind the button “Break it” in Part 2 needs.',
		notes: [
			'In Python, pow(g, x, p) computes g^x mod p. A negative exponent also works: pow(g, -5, p) is the inverse of g^5 mod p, so multiplying by it undoes a multiplication by g^5.',
			'A Python dictionary with a few hundred thousand entries is no problem here.',
			'You can check your answer yourself before you return it.',
		],
		links: [
			{ href: 'https://doi.org/10.1109/tit.1976.1055638', label: 'Diffie and Hellman, New directions in cryptography (1976)' },
			{ href: 'https://doi.org/10.1145/2810103.2813707', label: 'Adrian and others, Imperfect forward secrecy: how Diffie-Hellman fails in practice (2015)' },
		],
	},
	starter: UNUSED_JAVASCRIPT,
	python: { starter: exponentStarter, apiHint: EXPONENT_API },
	worked: {
		source: UNUSED_JAVASCRIPT,
		pythonSource: exponentSolution,
		title: 'Baby-step giant-step',
		prediction: 'Every fresh game is won: 100% success.',
		explanation:
			'The program writes the unknown exponent as a = i · m + j, where m is a little larger than the square root of p. It stores g^j for every j in a table. Then it divides A by g^m again and again until it meets a value from the table. This needs at most about 262,000 steps, while a loop over all exponents may need 17 billion. The fixed version is a much larger prime. For the 2048-bit group in Part 2 this method needs about 2^1024 steps. Better methods than this one exist for real groups, and Part 2 explains why they decide the real security. A larger prime stops this attack, but it does not stop Mallory in the other exercise.',
	},
	createGame: () => createExponentGame(),
};

export function mountDhMitmChallenge(panel: HTMLElement): StudentWorkspace {
	panel.classList.add('student-workspace');
	return mountStudentWorkspace(panel, {
		exercises: [relay, exponent],
		kind: 'Recover',
		level: 'Intermediate',
		heading: 'Challenge',
		kicker: 'STUDENT-WRITTEN PYTHON',
		goal: 'Attack a small Diffie–Hellman exchange: read Alice’s message as the man in the middle, then find her secret exponent.',
		intro:
			'Parts 2 and 3 of this page run two attacks for you. Now you write them yourself in Python and measure how often they work. In the first exercise you stand between Alice and Bob and may change what they send. In the second exercise you only listen. Alice and Bob exist only inside this page, and nothing goes over a network.',
		rules:
			'Every game makes new secret exponents, and in the first exercise also a new message. In the first exercise you win when you return exactly Alice’s message, Bob opens the same text with his own key, and the signed-share check of Part 4 would refuse the share you gave him. In the second exercise you win when you return the exponent that Alice chose. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
		runtimeHint:
			'Every game starts your program again from the beginning, with new secret values. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
		traceHint:
			'This shows what your program sent and received, and what happened after your answer. During the game your program never sees the secret exponents of Alice and Bob.',
		languages: ['python'],
		classroom: {
			title: 'A classroom experiment',
			steps: [
				'Run the starter of the first exercise without changing it. Bob opens the message, but your program cannot read it. Explain why.',
				'Draw Alice, Mallory and Bob. Write next to each person which exponents and which shared values this person knows after the attack.',
				'Write the attack and compare your measured success with your prediction.',
				'Explain why Mallory must seal the message again before Bob can open it.',
				'Solve the second exercise. Then say which of the two attacks a larger prime stops, and what stops the other one.',
			],
			handIn: 'Hand in your two programs, the exported results and one or two sentences that answer the last step.',
		},
		defaultTrials: 10,
		maxTrials: 20,
		pythonKit: { href: 'diffie-hellman-mitm-python-kit.zip', label: 'Download the Python kit' },
		exportFilename: 'diffie-hellman-mitm-challenge.json',
	});
}
