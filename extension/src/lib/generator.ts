import type { GeneratorHistoryEntry } from "./types.js";

const CHARSETS = {
  lower: ["abcdefghijklmnopqrstuvwxyz", "abcdefghijkmnopqrstuvwxyz"],
  upper: ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", "ABCDEFGHJKLMNPQRSTUVWXYZ"],
  digits: ["0123456789", "23456789"],
  symbols: "!@#$%^&*()-_=+[]{}|;:,.<>?",
} as const;

const DICEWARE_WORDS = (
  "acorn actor adapt adobe agate agent agile aging ahead alarm album alder alert algae alias alibi align alloy almond aloft alpha alpine amber amble amuse anchor angel angle ankle annex anvil apple apron arbor arena argon armor aroma arrow aspen atlas attic audio audit auger avail avert avian avoid awake award aware awash axiom azure bacon badge bagel baker balm bamboo banjo barge barley baron basil basin batch baton bayou beach beagle beard beast beech behold beige belfry belly bench beret berry berth bevel bison blade blame blank blaze bleak blend bless blimp blink bliss blitz block bloom blown bluff blunt blurt blush board boast bobcat bodega bogey boiler bonfire bonnet bonus boost booth border botany bough bounce bound boxer brace braid brain brake branch brand brass brave bravo bread break breeze briar brick bride brief brine bring brink brisk broad broil broke bronze brook broom broth brown brush bubble bucket buckle budget buffer bugle build bulge bulky bumper bunch bundle bunker bunny buoy burrow bushel butter button buyer bylaw cabin cable cacao cache cactus cadet cairn cajun camel cameo canal canary candle candy canoe canon canopy canyon caper capon carat carbon cargo carob carol carom carpet carrot carton carve cascade cashew casing cask castle catch cater caulk cause cavern caviar cedar celery cellar cello cement census center cereal chafe chain chair chalk champ chance change chant chapel charge charm chart chase chasm cheap check cheek cheer cheese cherry chess chest chewy chick chief child chili chill chime chimp china chirp chisel chive choir choke chord chore chrome chunk churn chute cider cigar cinch cinder cinema cipher circle circus citron citrus civic civil clack claim clamp clang clank clasp class clean clear cleat cleft clerk click cliff climb clinch cling clink cloak clock clone close cloth cloud clove clown cluck clump clung coach coast cobalt cobra cocoa codex coffee coffer cogent cohort collar colony color comet comfy comic comma conch condor confer conic cookie copper coral corded corgi cornea corner cornet corona corral corset cortex cosmic cosmos cotton couch cougar county coupe coupon course court cousin covert covet covey cowboy coyote cozy cradle craft cramp crane crank crape crate crave crawl craze crazy creak cream crease create credit creed creek creep creme crepe cress crest cricket crisp croak crock croft crone crony crook croon cross croup crowd crown crude cruel cruet cruise crumb crunch crust crypt cubic cubit cuddle cudgel cuff cumin cupid cupola curate curb curdle curfew curio curler curlew curry curse cursor curt curve curvy cuspid custom cutlet cyborg cycle cyclic cygnet cymbal cynic cypress dabble dacha dactyl dagger dahlia daily dainty dairy daisy dale dally damask dancer dander dandy danger dangle danish dapper daring darken darnel dart dasher datum daub daunt davit dawdle dawn daybed dazzle deacon dealer dealt debar debate debit debris debut decade decal decay deceit decent decide deck decode decor decoy decree deduce deed deepen deer defeat defect defend defer define deftly defuse defy degree deign deity delay delete delft deli delta deluge deluxe delve demand demean demise demo demur denial denim dense dental depart depend depict deploy depot depth deputy derby derive dermal"
).split(" ");

const HISTORY_KEY = "vw_gen_history_v1";

export interface PasswordGenOptions {
  length: number; uppercase: boolean; lowercase: boolean; digits: boolean;
  symbols: boolean; minDigits: number; minSymbols: number; excludeAmbiguous: boolean;
}
export interface PassphraseGenOptions { wordCount: number; separator: string; capitalize: boolean; includeNumber: boolean }

export const DEFAULT_PASSWORD_OPTS: PasswordGenOptions = {
  length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, minDigits: 2, minSymbols: 2, excludeAmbiguous: false,
};
export const DEFAULT_PASSPHRASE_OPTS: PassphraseGenOptions = { wordCount: 5, separator: "-", capitalize: true, includeNumber: true };

function randomIndex(bound: number): number {
  if (bound <= 1) return 0;
  const max = Math.floor(0x100000000 / bound) * bound;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0]! < max) return buf[0]! % bound;
  }
}

const pickChar = (set: string) => set[randomIndex(set.length)]!;

export function generatePassword(opts: Partial<PasswordGenOptions> = {}): { value: string; entropyBits: number } {
  const o = { ...DEFAULT_PASSWORD_OPTS, ...opts };
  const length = Math.max(6, Math.min(128, Math.floor(o.length)));
  const idx = o.excludeAmbiguous ? 1 : 0;
  const sets: Array<[boolean, string, number]> = [
    [o.lowercase, CHARSETS.lower[idx], 1],
    [o.uppercase, CHARSETS.upper[idx], 1],
    [o.digits, CHARSETS.digits[idx], Math.max(1, o.minDigits)],
    [o.symbols, CHARSETS.symbols, Math.max(1, o.minSymbols)],
  ];
  let pool = "";
  const req: string[] = [];
  for (const [on, set, min] of sets) {
    if (!on) continue;
    pool += set;
    for (let i = 0; i < Math.min(length, min); i++) req.push(pickChar(set));
  }
  if (!pool) pool = CHARSETS.lower[idx] + CHARSETS.upper[idx] + CHARSETS.digits[idx];

  const chars = req.slice(0, length);
  while (chars.length < length) chars.push(pickChar(pool));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return { value: chars.join(""), entropyBits: Math.round(length * Math.log2(pool.length) * 10) / 10 };
}

export function generatePassphrase(opts: Partial<PassphraseGenOptions> = {}): { value: string; entropyBits: number } {
  const o = { ...DEFAULT_PASSPHRASE_OPTS, ...opts };
  const count = Math.max(3, Math.min(12, Math.floor(o.wordCount)));
  const words = Array.from({ length: count }, () => {
    const w = DICEWARE_WORDS[randomIndex(DICEWARE_WORDS.length)]!;
    return o.capitalize ? w[0]!.toUpperCase() + w.slice(1) : w;
  });
  if (o.includeNumber) {
    const idx = randomIndex(count);
    words[idx] = `${words[idx]}${randomIndex(10)}`;
  }
  const bits = count * Math.log2(DICEWARE_WORDS.length) + (o.includeNumber ? Math.log2(10 * count) : 0);
  return { value: words.join(o.separator), entropyBits: Math.round(bits * 10) / 10 };
}

export async function loadGeneratorHistory(): Promise<GeneratorHistoryEntry[]> {
  const list = (await chrome.storage.session.get(HISTORY_KEY))[HISTORY_KEY];
  return Array.isArray(list) ? (list as GeneratorHistoryEntry[]) : [];
}

export async function recordGeneratorHistory(value: string, mode: "password" | "passphrase"): Promise<GeneratorHistoryEntry[]> {
  const next: GeneratorHistoryEntry[] = [
    { value, mode, created_at: new Date().toISOString() },
    ...(await loadGeneratorHistory()).filter((e) => e.value !== value),
  ].slice(0, 25);
  await chrome.storage.session.set({ [HISTORY_KEY]: next });
  return next;
}

export const clearGeneratorHistory = () => chrome.storage.session.remove(HISTORY_KEY);
