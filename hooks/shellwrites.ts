// review-guard's record of the files a shell command (Bash or PowerShell) wrote, for the review.
//
// Two ways to know them:
// - The text guess (`shellWrites` in scan.ts) reads the command and names what it writes. It is cheap and
//   right for plain commands, and the only way for files outside the repositories the look watches (the
//   session folder's and a leading cd's: so Claude's scratch folder, `git -C` and other repositories) and
//   for a command left running in the background.
// - The look (worktree.ts) asks git what changed, before and after a command whose writes the guess can't be
//   sure of (`unsure`: a change of folder, a script or tool it runs, a commit, or in PowerShell a .NET call).
//   Since 0.5.2 its list replaces the guess inside each repository it compared (docs/shell-writes-redesign.md):
//   it adds what only git saw (a script's or formatter's writes, a name after a `cd`), and drops a guessed
//   full name only when the look is sure it was not written (`unwritten`). Where the look failed, ran out of
//   time or was skipped, the guess stands; since 0.5.2 a relative name after a `cd` outside scratch then
//   stays as written, unplaced.
//
// register.ts runs the hooks, and has the review cycle, the status line and the log this module uses.
import type { EngineInterface } from 'claude-code'
import { CHANGES_FOLDER, COPIES, inScratch, languageOf, rulesFor, runOnlyScripts, shellWrites, startFolder, type Writer } from './scan.ts'
import type { Host } from './outgoing.ts'
import { homeDir, hostOf, inOwnFolder, logLine, pathsHere, remember, say, sayLeftOut, sessionFolder, tempDirs, whyOf } from './register.ts'
import {
  changedBetween,
  committedFiles,
  committedWrites,
  compareWithGuess,
  COMPARE_TEXT_UP_TO as LOOK_TEXT_UP_TO,
  type FileStat as RepoFileStat,
  gitSubcommands,
  headMove,
  trackedOf,
  ignoredOf,
  isFullPath,
  lookAll,
  MAX_ENTRIES as LOOK_MAX_ENTRIES,
  normalPath,
  relativeTo,
  repoFor,
  repoOf,
  underRoot,
  type Snapshot as RepoSnapshot,
  snapshot,
} from './worktree.ts'


/** A run script's file as it was just before the command: its spelling in the command, place, time and size. */
type Snapshot = { script: string; place: string; mtimeMs: number; size: number; text?: string }

/** A plain file's time and size, or undefined for a link, a folder, or one that can't be found or read. */
async function fileState($: EngineInterface, place: string): Promise<{ mtimeMs: number; size: number } | undefined> {
  const stat = await Promise.resolve().then(() => $.fs.stat(place)).catch(() => undefined)
  return stat?.kind === 'file' && !stat.isLink ? { mtimeMs: stat.mtimeMs, size: stat.size } : undefined
}

// A script up to this size is also compared by its text, so a copy that keeps both time and size
// (`cp -p`, `rsync -a`, `touch -r` after a write) still shows. Larger ones are compared by time and size.
const COMPARE_TEXT_UP_TO = 512 * 1024

/** A run script's text, when it is small enough to compare; undefined otherwise or when it can't be read. */
async function scriptText($: EngineInterface, place: string, size: number): Promise<string | undefined> {
  if (size > COMPARE_TEXT_UP_TO) return undefined
  return Promise.resolve().then(() => $.fs.read(place)).then(t => (typeof t === 'string' ? t : undefined)).catch(() => undefined)
}

/**
 * Before a shell command runs: the files of the scripts it only runs (`runOnlyScripts`), as they are now.
 * None for a command run in the background, which has not finished when the hook looks again. Never
 * throws: a failure means no snapshots, so nothing is left out of the review.
 */
async function snapshotRunScripts($: EngineInterface, command: string, background: boolean, powershell: boolean): Promise<Snapshot[]> {
  if (background) return []
  try {
    const out: Snapshot[] = []
    for (const [script, place] of runOnlyScripts(command, await pathsHere($), powershell)) {
      const state = await fileState($, place)
      if (!state) continue
      const text = await scriptText($, place, state.size)
      // A small script whose text can't be read can't be shown unchanged: it stays in the review.
      if (state.size <= COMPARE_TEXT_UP_TO && text === undefined) continue
      out.push({ script, place, ...state, text })
    }
    return out
  } catch {
    return []
  }
}

/**
 * After the command: the scripts from `before` whose file is as it was (same time and size, the same text
 * when it is small, still a plain file). The command only ran those. Comparing a file with itself needs no
 * clock, so a network share's clock can't fool it, and a copy, move, link, download or `touch` that
 * changed the file shows. (A copy of exactly the same text over it would not, and needs no review.)
 */
async function untouched($: EngineInterface, before: readonly Snapshot[]): Promise<Set<string>> {
  const out = new Set<string>()
  for (const b of before) {
    const now = await fileState($, b.place)
    if (!now || now.mtimeMs !== b.mtimeMs || now.size !== b.size) continue
    if (b.size <= COMPARE_TEXT_UP_TO && (await scriptText($, b.place, now.size)) !== b.text) continue
    out.add(b.script)
  }
  return out
}

// A shell result that came back while its command may still run: put in the background by the user,
// by a timeout, by a turn abort or to deliver a message. Its files can't be compared yet.
const STILL_RUNNING = ['backgroundTaskId', 'backgroundedByUser', 'backgroundedByTurnAbort', 'backgroundedToDeliverMessage', 'timedOutAfterMs', 'interrupted'] as const
const mayStillRun = (result: { result?: unknown }) => {
  const r = result.result
  return typeof r === 'object' && r !== null && STILL_RUNNING.some(k => Boolean((r as Record<string, unknown>)[k]))
}

/** `shellWrites(command, scratchFile)`, or `all` (every write, nothing blanked) if that throws; a throw is logged. */
export function blankedSafely($: EngineInterface, command: string, scratchFile: (target: string) => boolean, all: string[]): string[] {
  try {
    return shellWrites(command, scratchFile)
  } catch (err) {
    logLine($, `review-guard: a scratch script's text was kept in the review: it could not be read (${whyOf(err)})`)
    return all
  }
}

/**
 * For `shellWrites` in Bash: whether a redirect target, as the command spells it after its leading
 * variables are filled in, is a file in Claude's scratch folders (`inScratch`). Only a full path with no
 * variable, `~` or backtick left counts: where a relative name or `$TEMP` leads in the shell that ran it
 * (a failed `cd`, a profile that sets TEMP) is not known here.
 */
async function scratchTargets($: EngineInterface): Promise<(target: string) => boolean> {
  const { windows } = await pathsHere($)
  const rules = rulesFor('bash', windows)
  const temp = await tempDirs($)
  return target => !/[$`~]/.test(target) && /^(?:[A-Za-z]:)?[\\/]/.test(target) && inScratch(target, temp, rules)
}

/**
 * Before a shell command runs: Claude's scratch folder, when the command surely starts in it. That is a
 * command whose first part is `cd` into a full folder (`cd "$LOCALAPPDATA/Temp/claude/.../scratchpad" &&
 * ... > body.html`, `startFolder`), where that folder is already there and can be entered (so the cd can't
 * fail and leave a later write in the folder the shell was in, even after a `;`, and the command can't make
 * it first), the cd's word is one the shell expands as `startFolder` reads it (no `$` or `~` in single
 * quotes, no `~` in double quotes), nothing after it changes folder in any way `CHANGES_FOLDER` knows
 * (`os.chdir`, `git -C`, `--cwd`, another cd), and the folder is Claude's scratch folder both as written and
 * with every link followed. Undefined otherwise (any other folder: since 0.5.2 git's look finds what a
 * command wrote in a repository, so names are no longer placed outside scratch), for a command run in the
 * background, or on any failure: then every name stays as written. Never throws.
 */
let startDirFailSaid = false // a start-folder check that threw is logged once per load of the module

/** The scratch folder a shell command surely starts in (`startDir`), and how its paths read. */
type Start = { base: string; windows: boolean }

async function startDir($: EngineInterface, command: string, powershell: boolean, background: boolean): Promise<Start | undefined> {
  if (background) return undefined
  // .NET calls in PowerShell (`[IO.File]::WriteAllText('a.py', ...)`) read a relative name against the
  // process's own folder, which a Set-Location does not move: such a name is not in the start folder.
  if (powershell && /\[(?:System\.)?IO\.|WriteAll(?:Text|Lines|Bytes)|Environment\]::CurrentDirectory/i.test(command)) return undefined
  try {
    const paths = await pathsHere($)
    const base = startFolder(command, paths, powershell)
    if (base === undefined) return undefined
    const cd = /^\s*(?:cd|chdir|Set-Location|sl)\s+("[^"]*"|'[^']*'|[^\s;&|]+)/i.exec(command)
    const word = cd?.[1] ?? ''
    if (!cd || (word.startsWith("'") && /[$~]/.test(word)) || (word.startsWith('"') && word.includes('~'))) return undefined
    // An unquoted variable holding a space or a wildcard is split or globbed, and the cd may fail.
    if (!word.startsWith('"') && word.includes('$') && /[\s*?[]/.test(base)) return undefined
    const rest = command.slice(cd[0].length)
    // A cd piped on (`cd X | ...`, `cd X || ...`) moves only a subshell, or runs what follows when it fails.
    if (/^\s*\|/.test(rest) || CHANGES_FOLDER.test(rest)) return undefined
    // Programs that write into a folder they are given (`patch -d`, `unzip -d`), a program named by a
    // variable (`$c$d /c/proj` is a cd), or a bare folder run as a cd (`shopt -s autocd`).
    if (/\b(?:patch|unzip)\b[^;&|\n]*\s-d/.test(rest) || /(?:^|[;&|\n({]\s*)["']?\$/.test(rest) || /\bautocd\b/.test(rest)) return undefined
    // The folder, and where it really is (every link followed), must both be Claude's scratch folder; the
    // temp folders count as they are written and as they really are (macOS's /var is /private/var).
    const temp = await tempDirs($)
    const real = async (p: string) => (await Promise.resolve().then(() => $.fs.stat(p, { resolve: true })).catch(() => undefined))
    const roots = [...temp, ...(await Promise.all(temp.map(async t => (await real(t))?.realPath))).filter((r): r is string => r !== undefined)]
    const rules = rulesFor(powershell ? 'powershell' : 'bash', paths.windows)
    const stat = await real(base)
    if (stat?.kind !== 'dir' || stat.realPath === undefined) return undefined
    // A folder the cd can't enter (no right to pass through it, which listing does not need on Linux):
    // then a write after a `;` or a new line would land in the folder the shell was in. Reaching `base/.`
    // needs that right, and reads no entries.
    if (!(await Promise.resolve().then(() => $.fs.stat(`${base}/.`)).then(() => true, () => false))) return undefined
    // Scratch as written and as it really is, or neither: a folder spelled as scratch that leads out of it
    // (or one whose real place can't be told apart) places nothing, so its writes are never dropped as scratch.
    if (!inScratch(`${base}/x`, roots, rules) || !inScratch(`${stat.realPath.replace(/\\/g, '/')}/x`, roots, rules)) return undefined
    return { base, windows: paths.windows }
  } catch (err) {
    if (!startDirFailSaid) {
      startDirFailSaid = true
      logLine($, `review-guard: could not tell which folder a command starts in (${whyOf(err)}), so its files are reviewed under the names it wrote`)
    }
    return undefined
  }
}

/**
 * The names a command wrote, its relative ones placed in the scratch folder it starts in (`startDir`). A
 * bare file name (`body.html`, `./notes.py`) goes in `names`, so `remember` leaves it out as scratch and
 * says so; one with a folder in it may go through a link out of the scratch folder (`link/a.py`), so it goes
 * in `keep`, to be reviewed under its full name. Never a name with a `:` (`D:a.ts` is in D's own current
 * folder, `FileSystem::D:/x`), a `.` or `..` step after a leading `./` (through a link `..` may be
 * elsewhere), a `~` or `$` (not filled in here), or off Windows a `\`; those, and full names, stay as written.
 */
function placeInStart(names: string[], start: Start | undefined): { names: string[]; keep: string[] } {
  if (start === undefined) return { names, keep: [] }
  // A `\` divides folders only on Windows; elsewhere it is part of a file name, and such a name stays as written.
  const sep = start.windows ? /[\\/]/ : /\//
  const bare = (p: string) => /^[^\\/:~$]+$/.test(p) && p !== '..' && p !== '.'
  const relative = (p: string) =>
    /^[^\\/:~$][^:~$]*$/.test(p) && (start.windows || !p.includes('\\')) && !p.split(sep).some(part => part === '..' || part === '.' || part === '')
  const lead = start.windows ? /^(?:\.[\\/])+/ : /^(?:\.\/)+/
  const placed: string[] = []
  const keep: string[] = []
  for (const p of names) {
    const name = p.replace(lead, '')
    const full = `${start.base}/${start.windows ? name.replace(/\\/g, '/') : name}`
    if (bare(name)) placed.push(full)
    // A name with folders may go through a link out of scratch (`link/a.py`): it is reviewed, under its name
    // in the scratch folder, never left out as scratch.
    else if (relative(name)) keep.push(full)
    else placed.push(p)
  }
  return { names: placed, keep }
}


// --- The look: what git says a shell command changed ---------------------------------------------------
//
// For a command whose writes the guess can't be sure of (`unsure`), `lookBefore` takes `git status` of the
// repositories it may touch (side by side), and `lookAfter` takes it again once the command is done and
// compares the two (worktree.ts). `combine` then puts git's list in place of the guess in each repository it
// compared. A look that disagrees with the guess, fails or is skipped is recorded, with where its time went
// (`Step`), in ~/.claude/review-guard/looks.jsonl. (0.5.0 and 0.5.1 ran it as a shadow beside the guess and
// recorded every look in shadow.jsonl, to check it before it was used.)

/**
 * The repositories a command may touch, as they were just before it ran, and what else was writing then:
 * `running`, the other edits and shell commands under way; `done`, how many had finished (`asWriter`). And
 * the before look's steps (all finished), with how many were not kept (`MAX_STEPS`).
 */
type Looked = { snaps: RepoSnapshot[]; failed: { folder: string; why: string }[]; running: number; done: number; runsOthers: boolean; steps: Step[]; dropped: number }

// Edits and shell commands under way, and finished, in this session (`asWriter`): a file another one wrote
// while a command ran shows in git as that command's. During a review such a file, when the command never
// named it, waits for a review of its own (`rememberShellWrites`, through `remember`'s `fromOthers`), so it
// is never taken for the review's fix.
let writersRunning = 0
let writersDone = 0
// When this session last left a shell command running past its call (in the background, timed out): it may
// still be writing, so a look in the next half hour says others may be writing.
let backgroundAt = 0
const BACKGROUND_WRITES_MS = 30 * 60_000
export async function asWriter<T>(f: () => Promise<T>): Promise<T> {
  writersRunning++
  try {
    return await f()
  } finally {
    writersRunning--
    writersDone++
  }
}

// Programs that write files the command's text never names: formatters and fixers, and task runners where
// they start a command (a `make` in a message is not one).
const WRITING_TOOLS = /\b(?:prettier|black|ruff|eslint|biome|gofmt|rustfmt|autopep8|isort|yapf|clang-format|dprint)\b|\b(?:npm|pnpm|yarn|bun)\s+(?:run|exec|x)\b|\b(?:npx|bunx)\b|(?:^|[;&|\n(]\s*)(?:make|just|task)\b|\bcargo\s+(?:fmt|fix|clippy)\b|\bgo\s+(?:fmt|generate|mod)\b/i

/** Whether the guess can't be sure what a command wrote: it changes folder, runs a script or a writing tool, commits, or (PowerShell) calls .NET. */
function unsure(command: string, powershell: boolean, runScripts: readonly Snapshot[]): boolean {
  return CHANGES_FOLDER.test(command) || runScripts.length > 0 || WRITING_TOOLS.test(command) || gitSubcommands(command).includes('commit') ||
    (powershell && /\[(?:System\.)?IO\.|WriteAll(?:Text|Lines|Bytes)/i.test(command))
}

// A folder's repository root, kept for a while: each look costs a run of git. A folder in none is kept for
// less, so a `git init` there is soon seen.
const REPO_CACHE_MS = 5 * 60_000
const NO_REPO_CACHE_MS = 30_000
// A lookup that failed (git missing or too slow) is kept as long as "no repository", and fails again from
// the cache: each command records it, but doesn't wait on git again for it.
const repoCache = new Map<string, { root: string | undefined; at: number; error?: unknown }>()

async function cachedRepo(host: Host, folder: string, windows: boolean): Promise<string | undefined> {
  const key = normalPath(folder, windows)
  const hit = repoCache.get(key)
  if (hit && Date.now() - hit.at < (hit.root === undefined ? NO_REPO_CACHE_MS : REPO_CACHE_MS)) {
    // Said as cached, so the record doesn't count one failure as many.
    if (hit.error !== undefined) throw new Error(`${whyOf(hit.error)} (cached from an earlier look)`)
    return hit.root
  }
  if (repoCache.size > 200) repoCache.clear()
  try {
    const root = await repoOf(host, folder)
    repoCache.set(key, { root, at: Date.now() })
    return root
  } catch (err) {
    repoCache.set(key, { root: undefined, at: Date.now(), error: err })
    throw err
  }
}

// What went wrong with the look, each kind of trouble logged once per load of the module (it is
// recorded each time): a look that failed, and a record that could not be written, apart.
const lookSaid = new Set<string>()
function sayLookOnce($: EngineInterface, kind: string, text: string): void {
  if (lookSaid.has(kind) || lookSaid.size >= 100) return
  lookSaid.add(kind)
  logLine($, text)
}

/** A failure's reason without what changes from run to run (counts, folders, quoted text), to log each kind once. */
function reasonKind(why: string): string {
  return why.replace(/"[^"]*"|'[^']*'|[A-Za-z]:[\\/]\S*|\/\S+|\d+/g, '#').slice(0, 80)
}

// The record keeps its last lines up to this many characters (at most 3 MiB as UTF-8): under the engine's
// read limit (4 MiB), so it can always be read back and added to. Each line names at most `RECORD_PATHS` paths per list, with the count.
const RECORD_KEEP_BYTES = 1024 * 1024
const RECORD_PATHS = 50

/** Up to `RECORD_PATHS` of `paths`, and how many there were. */
const listed = (paths: string[]) => ({ count: paths.length, paths: paths.slice(0, RECORD_PATHS) })

/** Adds one line to the look's record, keeping its last `RECORD_KEEP_BYTES` characters. Never throws. */
async function recordLook($: EngineInterface, entry: Record<string, unknown>): Promise<void> {
  try {
    const home = await homeDir($)
    if (home === undefined) return
    const path = `${home}/.claude/review-guard/looks.jsonl`
    // Read, add, write: two commands ending at the same moment may lose a line, which a sample can spare.
    // A record that can't be read back (too big, damaged) is started again, and that is said.
    let old = ''
    if (await $.fs.exists(path)) {
      old = await Promise.resolve().then(() => $.fs.read(path)).then(t => (typeof t === 'string' ? t : '')).catch(err => {
        sayLookOnce($, 'reread', `review-guard: the look's record could not be read back (${whyOf(err)}), so it was started again`)
        return ''
      })
    }
    const lines = old.split('\n').filter(l => l.trim() !== '')
    lines.push(JSON.stringify({ at: new Date().toISOString(), ...entry }))
    let bytes = 0
    let keep = lines.length
    while (keep > 0 && bytes + (lines[keep - 1]?.length ?? 0) + 1 <= RECORD_KEEP_BYTES) bytes += (lines[--keep]?.length ?? 0) + 1
    await $.fs.write(path, `${lines.slice(Math.min(keep, lines.length - 1)).join('\n')}\n`)
  } catch (err) {
    sayLookOnce($, 'record', `review-guard: could not write the look's record (${whyOf(err)}); the review is not affected`)
  }
}

/** `extra` goes into the record too: the steps (`StepsOf`), and the repositories that failed before. */
async function lookFailed($: EngineInterface, stage: string, err: unknown, extra: Record<string, unknown> = {}): Promise<undefined> {
  sayLookOnce($, `look ${stage} ${reasonKind(whyOf(err))}`, `review-guard: the look at what a command changed failed ${stage} (${whyOf(err)}); its writes there are found by the guess instead`)
  await recordLook($, { failed: `${stage}: ${whyOf(err)}`, ...extra })
  return undefined
}

// A look never holds a command up longer than this, before it or after (less when the hook's budget is
// short): past it, the command goes on unlooked at, its running out of time is recorded, and the look stops
// at its next step (`Stop`) without recording anything more.
const LOOK_MS = 4_000
// How much longer a look that is already writing its record holds the command up, at most.
const RECORD_GRACE_MS = 1_000

/**
 * One timed step of a look, for the record: what ran (each git run, as `git status`, `git config` (the
 * filter check before a status or diff), `git rev-parse`, `git diff` or `git check-ignore`; and `look`, one
 * repository's whole look, its file reads included), in which folder, when it started (`at`, milliseconds
 * into the look) and how long it took (`ms`; none when the look ran out of time while it was still running).
 * Times are the wall clock's, whatever clock the engine gives. At most `MAX_STEPS` are kept, the rest counted.
 */
type Step = { what: string; in?: string; at: number; ms?: number }
const MAX_STEPS = 120

/**
 * A look under way: `over` once it ran out of time (`lookInTime`), when it reads and records nothing more;
 * `recording` once it has started writing its record, which then finishes, cap or not (so no second, late
 * line). Its steps so far, timed from `startedAt`, and how many more there were than `MAX_STEPS`.
 */
type Stop = { over: boolean; recording: boolean; startedAt: number; steps: Step[]; dropped: number }

/** What a record keeps of a look's steps: copies, so a step still running when it was taken stays without `ms`. */
type StepsOf = { steps: { before?: Step[]; after?: Step[] }; stepsDropped?: number }
const frozen = (steps: readonly Step[]): Step[] => steps.map(s => ({ ...s }))
function stepsOf(stop: Stop, which: 'before' | 'after', before?: Looked): StepsOf {
  const dropped = stop.dropped + (before?.dropped ?? 0)
  return { steps: { ...(before ? { before: before.steps } : {}), [which]: frozen(stop.steps) }, ...(dropped > 0 ? { stepsDropped: dropped } : {}) }
}

/** Runs `f` as a step of the look `stop`, timed. */
async function timed<T>(stop: Stop, what: string, where: string | undefined, f: () => Promise<T>): Promise<T> {
  const step: Step = { what, ...(where !== undefined ? { in: where } : {}), at: Date.now() - stop.startedAt }
  if (stop.steps.length < MAX_STEPS) stop.steps.push(step)
  else stop.dropped++
  try {
    return await f()
  } finally {
    step.ms = Date.now() - stop.startedAt - step.at
  }
}

/** The git subcommand and folder (`-C`) of a git argv, past its options; undefined for another program. */
function gitStep(argv: readonly string[]): { what: string; in?: string } | undefined {
  if (!/(?:^|[\\/])git(?:\.exe)?$/i.test(argv[0] ?? '')) return undefined
  let dir: string | undefined
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i] ?? ''
    if (a === '-C') dir = argv[++i]
    else if (a === '-c') i++
    else if (!a.startsWith('-')) return { what: `git ${a}`, ...(dir !== undefined ? { in: dir } : {}) }
  }
  return { what: 'git', ...(dir !== undefined ? { in: dir } : {}) }
}

/** `host` with each git run timed as a step of `stop`. */
function timedHost(host: Host, stop: Stop): Host {
  return {
    ...host,
    run: (argv, init) => {
      const step = gitStep(argv)
      return step ? timed(stop, step.what, step.in, () => host.run(argv, init)) : host.run(argv, init)
    },
  }
}

const LOOK_LATE = Symbol('look late')
const CLOCK_FAILED = Symbol('clock failed')

// What a hook keeps of its budget (HookBudget, 10 s, which a look's wait for the clock counts against) for
// its own work after the looks: queueing the files and writing the record.
const BUDGET_KEPT_MS = 2_500

/**
 * `look(stop)`, or undefined once `limitMs` (at most `LOOK_MS`) have passed: then `stop.over` is set, and
 * that is recorded (with `late(stop)` too) and logged once. A look already writing its record is waited for
 * instead. Should the engine's clock fail, the runtime's own timer keeps the limit; with neither, the look
 * is given up and the guess is used. Never throws.
 */
async function lookInTime<T>($: EngineInterface, stage: string, limitMs: number, look: (stop: Stop) => Promise<T>, late: (stop: Stop) => Record<string, unknown>): Promise<T | undefined> {
  const stop: Stop = { over: false, recording: false, startedAt: Date.now(), steps: [], dropped: 0 }
  const limit = Math.min(limitMs, LOOK_MS)
  if (!(limit > 0)) {
    // No time left in the hook for a look: said and recorded, like one that ran out of time.
    stop.over = true
    void lookFailed($, stage, new Error('the hook had no time left for it'), late(stop))
    return undefined
  }
  const over = new AbortController()
  const timers = globalThis as { setTimeout?: (run: () => void, ms: number) => unknown; clearTimeout?: (id: unknown) => void }
  let fallback: unknown
  const timer = Promise.resolve()
    .then(() => $.clock.sleep(limit, { signal: over.signal }))
    .then(() => LOOK_LATE, err => {
      // Aborted: the look was first. A clock that failed: the runtime's timer, for what is left of the limit.
      if (over.signal.aborted) return new Promise<never>(() => {})
      if (typeof timers.setTimeout === 'function') {
        sayLookOnce($, 'clock', `review-guard: the engine's clock failed (${whyOf(err)}); the look at what a command changed is timed by the runtime's own timer`)
        return new Promise<typeof LOOK_LATE>(done => { fallback = timers.setTimeout?.(() => done(LOOK_LATE), Math.max(0, limit - (Date.now() - stop.startedAt))) })
      }
      sayLookOnce($, 'clock', `review-guard: the look at what a command changed was given up: the clock failed (${whyOf(err)}); its writes are found by the guess instead`)
      return CLOCK_FAILED
    })
  try {
    const looking = look(stop)
    const won = await Promise.race([looking, timer])
    if (won === CLOCK_FAILED) {
      stop.over = true
      return undefined
    }
    if (won !== LOOK_LATE) return won as T
    // Past its writing of the record, the look is as good as done: one line for this command, not two. It
    // gets a little longer to write it, then the command goes on and the write finishes on its own.
    if (stop.recording) {
      const grace = new AbortController()
      try {
        const graceOver = Promise.resolve()
          .then(() => $.clock.sleep(RECORD_GRACE_MS, { signal: grace.signal }))
          .then(() => LOOK_LATE, () => new Promise<never>(() => {}))
        const done = await Promise.race([looking, graceOver])
        return done === LOOK_LATE ? undefined : (done as T)
      } finally {
        grace.abort()
      }
    }
    stop.over = true
    // Recorded while the command goes on: writing the record is no reason to hold it up longer. Its steps,
    // as they were now, say where the time went (one with no `ms` was still running).
    void lookFailed($, stage, new Error(`it took over ${Math.round(limit / 100) / 10} seconds`), late(stop))
    return undefined
  } catch (err) {
    // The looks catch everything themselves; should one throw all the same, it is said, not lost.
    sayLookOnce($, 'look threw', `review-guard: the look at what a command changed failed ${stage} (${whyOf(err)}); its writes there are found by the guess instead`)
    return undefined
  } finally {
    over.abort()
    if (fallback !== undefined) timers.clearTimeout?.(fallback)
  }
}

/**
 * A file as the look sees it: `fileState`, with its text when asked and small enough (not for a file that
 * holds a NUL: a binary one, compared by time and size). Nothing once the look is over (`stop`).
 */
async function lookAt($: EngineInterface, path: string, withText: boolean, stop: Stop): Promise<RepoFileStat> {
  if (stop.over) return undefined
  const state = await fileState($, path)
  if (!state || !withText || state.size > LOOK_TEXT_UP_TO || stop.over) return state
  const text = await Promise.resolve().then(() => $.fs.read(path)).then(t => (typeof t === 'string' && !t.includes('\0') ? t : undefined)).catch(() => undefined)
  return text === undefined ? state : { ...state, text }
}

/**
 * Before a shell command runs: `git status` of the session folder's repository and of the one it cd's into,
 * when the guess can't be sure what it writes (`unsure`). A folder git can't be run in is recorded and
 * skipped; the others are still looked at. Undefined when there is nothing to look at, for a background
 * command (no "after"), and when the look fails (recorded). Never throws.
 */
async function lookBefore($: EngineInterface, command: string, powershell: boolean, background: boolean, runScripts: readonly Snapshot[], stop: Stop): Promise<Looked | undefined> {
  try {
    if (background || !unsure(command, powershell, runScripts)) return undefined
    const host = timedHost(hostOf($), stop)
    const paths = await pathsHere($)
    const running = writersRunning
    const done = writersDone
    const named = [await sessionFolder($), startFolder(command, paths, powershell)].filter((f): f is string => f !== undefined)
    const folders = named.filter((f, i) => named.findIndex(g => normalPath(g, paths.windows) === normalPath(f, paths.windows)) === i)
    // Side by side: on Windows most of a look is starting git, so each folder and repository waits for the
    // slowest one, not for all of them in turn. The results keep the folders' order (the session's first).
    const found = await Promise.all(folders.map(folder => cachedRepo(host, folder, paths.windows).then(
      root => ({ folder, root }),
      err => ({ folder, root: undefined, why: whyOf(err) }),
    )))
    const roots: string[] = []
    const failed: { folder: string; why: string }[] = []
    for (const f of found) {
      if ('why' in f) failed.push({ folder: f.folder, why: f.why })
      const root = f.root
      if (root !== undefined && !roots.some(r => normalPath(r, paths.windows) === normalPath(root, paths.windows))) roots.push(root)
    }
    const looked = await Promise.all(roots.map(root => timed(stop, 'look', root, () => snapshot(host, (p, t) => lookAt($, p, t, stop), root)).then(
      snap => ({ snap }),
      err => ({ root, why: whyOf(err) }),
    )))
    const snaps: RepoSnapshot[] = []
    for (const l of looked) {
      if ('snap' in l) snaps.push(l.snap)
      else failed.push({ folder: l.root, why: l.why })
    }
    if (stop.over || (snaps.length === 0 && failed.length === 0)) return undefined
    for (const f of failed) sayLookOnce($, `look before ${reasonKind(f.why)}`, `review-guard: the look at what a command changed could not read ${f.folder} (${f.why}); its writes there are found by the guess instead`)
    if (snaps.length === 0) {
      stop.recording = true
      await recordLook($, { failed: failed.map(f => `before the command, ${f.folder}: ${f.why}`).join('; '), ...stepsOf(stop, 'before') })
      return undefined
    }
    // A script or tool it runs may run git itself (a pull), out of sight of `headMove`. Every step is over
    // here (each look above settled), so the copy is final.
    return { snaps, failed, running, done, runsOthers: runScripts.length > 0 || WRITING_TOOLS.test(command), steps: frozen(stop.steps), dropped: stop.dropped }
  } catch (err) {
    if (stop.over) return undefined
    stop.recording = true
    return lookFailed($, 'before the command', err, stepsOf(stop, 'before'))
  }
}

/** The repositories that failed before the command, as a record's `repos` (none: nothing). */
const failedBefore = (seenBefore: Looked) => (seenBefore.failed.length > 0 ? { repos: seenBefore.failed.map(f => ({ repo: f.folder, failed: f.why })) } : {})

/** What a record of an after look that did not finish keeps: what failed before it, and both looks' steps. */
const lookLate = (seenBefore: Looked) => (stop: Stop): Record<string, unknown> => ({ ...failedBefore(seenBefore), ...stepsOf(stop, 'after', seenBefore) })

/**
 * What the after look found, for `combine` and the record:
 * - `add`: code files git saw the command write that the guess did not name by their full path;
 * - `drop`: full names the guess found that git says were not written (and doesn't ignore), in a repository
 *   it compared whose ignored names it could all ask about;
 * - `seen`: every path git saw written, full, in the repositories it compared (a relative name the guess
 *   could not place is matched against these);
 * - `others`: other writers may have been at work meanwhile, so `add` may hold their files;
 * - `repos`, `unplaced` and `steps`: what the record keeps.
 */
type LookResult = { add: string[]; drop: string[]; seen: string[]; others: boolean; repos: Record<string, unknown>[]; unplaced: number; steps: StepsOf }

// At most this many guessed names are checked for dropping in one repository: past it, none is dropped.
const MAX_DROP_CHECKS = 50

/**
 * Of `names` (full guessed names in `repo` that git did not see written and does not ignore; `rel` gives
 * each one's path under the root), the ones the look shows surely were not written, to drop. A name stays
 * (more review, never less) when the look can't be sure of it:
 * - it has a `..` step (through a link it may be another file than its text says);
 * - git lists it, before or after, unless its text was compared both times (a file already changed, or one
 *   git lists but could not read, may have been written with its time and size kept);
 * - git lists it as taken out of the index (`D.`), whose rewrite it doesn't report;
 * - it is under a folder git lists whole (`vendor/`: a repository nested in this one), or a commit in the
 *   command took it in;
 * - git doesn't show it as tracked with every change shown (`trackedOf`): hidden (assume-unchanged,
 *   skip-worktree), untracked, spelled otherwise than git's file (case, a stream, a trailing dot), or git
 *   can't say;
 * - it is a link, or not really in the repository (a folder on its way links out), or can't be looked at.
 * Names are compared as `normalPath` reads them (case too, on Windows). Never throws: on any failure it
 * drops nothing.
 */
async function unwritten($: EngineInterface, host: Host, repo: string, names: string[], rel: Map<string, string>, before: RepoSnapshot, after: RepoSnapshot, committed: string[], windows: boolean, stop: Stop): Promise<string[]> {
  try {
    const fold = (p: string) => normalPath(p, windows)
    const byFold = (snap: RepoSnapshot) => new Map([...snap.state.entries.keys()].map(k => [fold(k), k]))
    const was = byFold(before)
    const now = byFold(after)
    const folders = [...before.state.entries.keys(), ...after.state.entries.keys()].filter(k => k.endsWith('/')).map(k => `${fold(k)}/`)
    const took = new Set(committed.map(fold))
    const candidates = names.filter(p => {
      const r = rel.get(p) ?? ''
      if (r === '' || p.split(/[\\/]/).includes('..')) return false
      const f = fold(r)
      if (took.has(f) || folders.some(dir => f.startsWith(dir))) return false
      const k0 = was.get(f)
      const k1 = now.get(f)
      if (k0 === undefined && k1 === undefined) return true
      // Taken out of the index (`git rm --cached`): git reports the deletion, not a rewrite of the file.
      if ([before.state.entries.get(k0 ?? ''), after.state.entries.get(k1 ?? '')].some(l => l?.startsWith('D'))) return false
      return k0 !== undefined && k1 !== undefined && before.stats.get(k0)?.text !== undefined && after.stats.get(k1)?.text !== undefined
    })
    if (candidates.length === 0 || candidates.length > MAX_DROP_CHECKS || stop.over) return []
    const tracked = new Set([...await trackedOf(host, repo, candidates.map(p => rel.get(p) ?? ''), windows)].map(fold))
    const real = async (p: string) => (await Promise.resolve().then(() => $.fs.stat(p, { resolve: true })).catch(() => undefined))?.realPath
    const root = await real(repo)
    if (root === undefined || stop.over) return []
    const out: string[] = []
    for (const p of candidates) {
      if (stop.over) return []
      if (!tracked.has(fold(rel.get(p) ?? ''))) continue
      const own = await Promise.resolve().then(() => $.fs.stat(p)).catch(() => undefined)
      if (own === undefined || own.isLink) continue
      const at = await real(p)
      if (at === undefined || relativeTo(root, at, windows) === undefined) continue
      out.push(p)
    }
    return out
  } catch {
    return []
  }
}

/**
 * After the command: `git status` again, what changed (`changedBetween`, plus what a commit it made took
 * in, `committedWrites`), and how that compares with `guessed`, the names the guess found (before
 * `remember` leaves scratch ones out: those are outside every repository). A relative name the guess could
 * not place is not compared here, only counted (`combine` matches it). Each repository is compared on its
 * own, so one that fails doesn't lose the others: the guess stands there. Undefined when the whole look
 * failed (recorded). Never throws.
 */
async function lookAfter($: EngineInterface, seenBefore: Looked, command: string, powershell: boolean, guessed: readonly string[], stop: Stop): Promise<LookResult | undefined> {
  const add: string[] = []
  const drop: string[] = []
  const seenAll: string[] = []
  try {
    const host = timedHost(hostOf($), stop)
    const { windows } = await pathsHere($)
    const full = (p: string) => fullName(p, windows, powershell)
    const placed = guessed.filter(full)
    const unplaced = guessed.filter(p => !full(p))
    const roots = seenBefore.snaps.map(s => s.repo)
    // Each repository on its own and side by side (as before the command); its lines stay together, in order.
    const compared = await Promise.all(seenBefore.snaps.map(async (before): Promise<Record<string, unknown>[]> => {
      const repo = before.repo
      const repos: Record<string, unknown>[] = []
      try {
        const after = await timed(stop, 'look', repo, () => snapshot(host, (p, t) => lookAt($, p, t, stop), repo, before))
        const read = headMove(command, before.state.head, after.state.head)
        // A commit beside a script or tool that may itself run git (a pull): the new commits may be others' work.
        const move = read === 'commit' && seenBefore.runsOthers ? 'other' : read
        if (move === 'other') return [{ repo, skipped: 'a git command in it moves HEAD or brings in other work' }]
        const seen = changedBetween(before, after)
        // Every file a commit in the command took in: none of them is dropped below, read or not.
        let committed: string[] = []
        if (move === 'commit' && before.state.head !== undefined && after.state.head !== undefined) {
          committed = await committedFiles(host, repo, before.state.head, after.state.head)
          const files = committed.filter(p => !seen.includes(p))
          const looked = await lookAll((p, t) => lookAt($, p, t, stop), repo, files, p => before.stats.get(p)?.text !== undefined)
          seen.push(...committedWrites(before, files.map(p => [p, looked.get(p)])))
        }
        // Each guessed name goes to the deepest repository that holds it; a name with a `..` step that
        // climbs out of every root holds none.
        const mine = placed.filter(p => repoFor(roots, p, windows) === repo)
        const { gitOnly, guessOnly } = compareWithGuess(repo, seen, mine, windows, p => languageOf(p) !== undefined)
        // Git never lists an ignored file, so a guessed one it ignores is no disagreement.
        const rel = new Map(guessOnly.map(p => [p, relativeTo(repo, p, windows) ?? '']))
        // Asked all at once; should git refuse that (a name in a submodule fails the whole call), one by one,
        // so one such name leaves the others' answers.
        const wanted = [...new Set([...rel.values()].filter(r => r !== ''))]
        const names = wanted.slice(0, LOOK_MAX_ENTRIES)
        // Whether every name got its answer: if not, no guessed name here is dropped.
        let answered = true
        const ignored = await ignoredOf(host, repo, names).catch(async err => {
          const each = new Set<string>()
          // Git too slow, not a name it refused: asking one by one would only be slower. Nothing is dropped.
          if (/abort|still running|timed? ?out/i.test(whyOf(err))) {
            answered = false
            repos.push({ repo, partial: `git would not say which names are ignored (${whyOf(err)})` })
            return each
          }
          let refused = 0
          for (const name of names.slice(0, RECORD_PATHS)) {
            if (stop.over) break
            for (const hit of await ignoredOf(host, repo, [name]).catch(() => {
              refused++
              return new Set<string>()
            })) each.add(hit)
          }
          const skipped = Math.max(0, names.length - RECORD_PATHS)
          if (refused + skipped > 0 || stop.over) answered = false
          if (refused + skipped > 0) {
            repos.push({ repo, partial: `git would not say whether ${refused + skipped} name(s) are ignored (${whyOf(err)})` })
            sayLookOnce($, `ignored ${reasonKind(whyOf(err))}`, `review-guard: git would not say which names it ignores in ${repo} (${whyOf(err)}); those names stay in the review`)
          }
          return each
        })
        const notIgnored = guessOnly.filter(p => !ignored.has(rel.get(p) ?? ''))
        // What `combine` matches relative names against: only what the comparison counts (and `add` holds),
        // so a name matched there is never lost (a `.claude/` file stays the guess's).
        seenAll.push(...seen.filter(p => languageOf(p) !== undefined && !/(^|\/)\.claude\//.test(p)).map(p => underRoot(repo, p)))
        add.push(...gitOnly)
        // More names than were asked about (`LOOK_MAX_ENTRIES`) count as unanswered too.
        if (answered && names.length === wanted.length) drop.push(...await unwritten($, host, repo, notIgnored, rel, before, after, committed, windows, stop))
        repos.push({
          repo,
          agree: gitOnly.length === 0 && notIgnored.length === 0,
          gitOnly: listed(gitOnly),
          guessOnly: listed(notIgnored),
          ignored: listed(guessOnly.filter(p => !notIgnored.includes(p))),
        })
      } catch (err) {
        repos.push({ repo, failed: whyOf(err) })
        sayLookOnce($, `look after ${reasonKind(whyOf(err))}`, `review-guard: the look at what a command changed could not read ${repo} after a command (${whyOf(err)}); its writes there are found by the guess instead`)
      }
      return repos
    }))
    const repos: Record<string, unknown>[] = [...seenBefore.failed.map(f => ({ repo: f.folder, failed: f.why })), ...compared.flat()]
    // Other edits or commands under way while this one ran (or still), or a shell command left running
    // lately: their files may show as this one's.
    const others = seenBefore.running > 0 || writersRunning > 0 || writersDone - seenBefore.done > 1 || Date.now() - backgroundAt < BACKGROUND_WRITES_MS
    if (stop.over) return undefined
    return { add, drop, seen: seenAll, others, repos, unplaced: unplaced.length, steps: stepsOf(stop, 'after', seenBefore) }
  } catch (err) {
    if (stop.over) return undefined
    stop.recording = true
    return lookFailed($, 'after the command', err, lookLate(seenBefore)(stop))
  }
}

/**
 * The guess's names with git's list put in their place (`look`), in the repositories the look compared:
 * - a full name git says was not written (`drop`, `unwritten`) is left out;
 * - a relative name is left out when, placed in `bases` (see `rememberShellWrites`), it is exactly a code
 *   file git saw written outside `.claude/` (`look.seen`, the files `look.add` holds): it is then reviewed
 *   under git's full name instead. Any other relative name stays as written (it may be outside every
 *   repository, or after a cd the command's text doesn't make sure of);
 * - every name outside those repositories, and every name when there is no look, stays.
 * `named` gets the `normalPath` key (lower case on Windows) of each file a relative name was matched to:
 * `rememberShellWrites` queues those as the command's own writes (without `fromOthers`), and the rest of
 * `look.add` beside them.
 */
function combine(names: string[], look: LookResult | undefined, bases: readonly string[], windows: boolean, powershell: boolean, named: Set<string>): string[] {
  if (look === undefined) return names
  const dropped = new Set(look.drop.map(p => normalPath(p, windows)))
  const seen = new Set(look.seen.map(p => normalPath(p, windows)))
  const placeable = (p: string) => /^[^\\/:~$]/.test(p) && !p.split(/[\\/]/).some(part => part === '..') && (windows || !p.includes('\\'))
  return names.filter(p => {
    if (fullName(p, windows, powershell)) return !dropped.has(normalPath(p, windows))
    if (!placeable(p)) return true
    const hits = bases.map(base => normalPath(`${base}/${p}`, windows)).filter(full => seen.has(full))
    for (const hit of hits) named.add(hit)
    return hits.length === 0
  })
}

/**
 * Whether a guessed name is a full path, as the look reads it (`isFullPath`), for the shell that wrote it:
 * in PowerShell a name from `/` or `\` (`/c/repo/a.py`) is a folder on the current drive, not drive C.
 */
function fullName(p: string, windows: boolean, powershell: boolean): boolean {
  return isFullPath(p, windows) && !(windows && powershell && /^[\\/](?![\\/])/.test(p))
}

/** The record's line for a look `combine` used, when there is something in it to see: a disagreement, a failure, a skip. */
function worthRecording(look: LookResult): boolean {
  return look.repos.some(r => r.agree !== true)
}

/**
 * Code is also changed from a shell (sed -i, a redirect, a script that writes files). Once a shell
 * command has run, the code files it wrote are remembered for the review, less the scripts it only ran
 * (`before` holds them as they were), Claude's scratch files (kept when the command copies or moves), and
 * the names in a Bash command that only writes and runs scratch scripts (`blankScratchBodies`). A command that failed may still have written, so it counts; one that was refused never ran.
 * What is left out is named on the status line, after `said` when the guard already put a line there.
 * With `seenBefore` (`lookBefore`), git's look after the command puts its list in place of those names in
 * the repositories it compared (`combine`). Never throws: it only remembers.
 */
async function rememberShellWrites<R extends { deny?: unknown; result?: unknown }>($: EngineInterface, result: R, command: string, before: readonly Snapshot[], powershell: boolean, budgetLeft: () => number, said?: string, agentId?: string, start?: Start, seenBefore?: Looked): Promise<R> {
  // Whether the after look ran (it records what failed before it): if not, those failures are recorded here.
  let lookedAfter = false
  // The look's line for the record, written last, whatever happens to the queueing.
  let toRecord: Record<string, unknown> | undefined
  try {
    if (result.deny === undefined) {
      // A command that changes folder (`CHANGES_FOLDER`): its relative paths are not the session's. A shell
      // may keep the new folder, so neither are those of the same agent's later commands: that agent goes
      // into `ownFolder`. A word that is not really a command (in a message, say) only means more review.
      // `inOwnFolder` never rejects, and logs a failed save rather than cover the guard's notice (`said`).
      if (agentId !== undefined && CHANGES_FOLDER.test(command)) await inOwnFolder($, agentId)
      const writer: Writer = powershell ? 'powershell' : 'bash'
      // A Bash command that only writes and runs scratch scripts writes nothing their text names
      // (`blankScratchBodies`, whose forms leave no room for a copy). The names it drops are said.
      const all = shellWrites(command)
      // `scratchTargets` can't reject today (its reads are each caught); should that change, the text is kept.
      const scratchFile = powershell || !command.includes('<<')
        ? undefined
        : await scratchTargets($).catch(err => {
          logLine($, `review-guard: a scratch script's text was kept in the review: the scratch folders could not be read (${whyOf(err)})`)
          return undefined
        })
      const written = scratchFile ? blankedSafely($, command, scratchFile, all) : all
      const inScript = all.filter(path => !written.includes(path))
      const compare = written.length > 0 && before.length > 0 && !mayStillRun(result)
      const onlyRun = compare
        ? await untouched($, before).catch(err => {
          logLine($, `review-guard: could not tell which scripts a command only ran (${whyOf(err)}), so they are reviewed as written`)
          return new Set<string>()
        })
        : new Set<string>()
      const guessed = placeInStart(written.filter(path => !onlyRun.has(path)), start)
      // The look after the command, before anything is queued: in each repository it compares, git's list
      // goes in place of the guess's names (`combine`). A command that may still run has no "after".
      let look: LookResult | undefined
      if (mayStillRun(result)) backgroundAt = Date.now()
      else if (seenBefore !== undefined) {
        lookedAfter = true
        look = await lookInTime($, 'after the command', budgetLeft() - BUDGET_KEPT_MS, stop => lookAfter($, seenBefore, command, powershell, [...guessed.names, ...guessed.keep], stop), lookLate(seenBefore))
        if (look !== undefined && worthRecording(look)) toRecord = { shell: writer, repos: look.repos, unplaced: look.unplaced, ...(look.others ? { othersWriting: true } : {}), ...look.steps }
      }
      const paths = await pathsHere($)
      // Where a relative name is matched to git's list: the folder a leading cd goes into, when the text
      // names one. Else the session's folder, only when that is surely where the command ran: no change of
      // folder, the main loop's own command (an agent may work in a worktree of its own), and no other writer
      // at work meanwhile (whose file of the same name would take the real one's place).
      const cdFolder = startFolder(command, paths, powershell)
      const sure = cdFolder === undefined && !CHANGES_FOLDER.test(command) && agentId === undefined && look?.others === false
      const bases = look === undefined ? [] : [cdFolder ?? (sure ? await sessionFolder($) : undefined)].filter((f): f is string => f !== undefined && isFullPath(f, paths.windows))
      const named = new Set<string>()
      const keep = combine(guessed.keep, look, bases, paths.windows, powershell, named)
      const kept = combine(guessed.names, look, bases, paths.windows, powershell, named)
      const lang = (path: string): [string, string] => [path, languageOf(path) ?? 'other code']
      // A scratch file named by a copy or move may be the source of a write into the project: keep it.
      // The names to keep first: should that throw, nothing has been left out as scratch without a word.
      await remember($, keep.map(lang), writer, true, agentId, !CHANGES_FOLDER.test(command))
      const scratch = await remember($, kept.map(lang), writer, COPIES.test(command), agentId, !CHANGES_FOLDER.test(command))
      if (look !== undefined) {
        // Git's full names for files the command named relatively (matched in `bases`): its own writes, like
        // any name it wrote.
        const own = look.add.filter(p => named.has(normalPath(p, paths.windows)))
        // What only git saw, which the command never named. During a review, with other writers at work
        // meanwhile, they may be another's files: they wait for a review of their own, so none is taken for
        // the review's fix.
        const unnamed = look.add.filter(p => !named.has(normalPath(p, paths.windows)))
        // Files of a repository inside the scratch folder are left out as scratch, and said, like the guess's.
        scratch.push(...await remember($, own.map(lang), writer, false, agentId, true))
        scratch.push(...await remember($, unnamed.map(lang), writer, false, agentId, true, look.others))
      }
      await sayLeftOut($, scratch, written.filter(path => onlyRun.has(path)), said, inScript)
    }
  } catch (err) {
    // A command whose writes could not be read or recorded is one fewer file in the review, not a stopped command, but say so.
    say($, `review-guard: could not record the files a shell command wrote (${whyOf(err)}); ask for a review by hand`)
  }
  if (toRecord !== undefined) await recordLook($, toRecord)
  // No after look (the command was refused, may still be running, or its writes could not be read): what
  // failed before it is recorded all the same.
  if (seenBefore !== undefined && !lookedAfter && seenBefore.failed.length > 0) {
    const why = result.deny !== undefined ? 'the command was refused' : mayStillRun(result) ? 'the command may still be running' : 'its writes could not be read'
    await recordLook($, { failed: `after the command: not looked at (${why})`, ...failedBefore(seenBefore), steps: { before: seenBefore.steps }, ...(seenBefore.dropped > 0 ? { stepsDropped: seenBefore.dropped } : {}) })
  }
  return result
}

/** What a shell command's hook learns before the guard's own checks run: see `prepareShell`. */
export type ShellPrep = { before: Snapshot[]; start: Start | undefined; powershell: boolean; background: boolean }

/**
 * Before a shell command, ahead of the guard's checks: the scripts it only runs, as they are now
 * (`snapshotRunScripts`), and the scratch folder it surely starts in (`startDir`). Never throws.
 */
export async function prepareShell($: EngineInterface, command: string, powershell: boolean, background: boolean): Promise<ShellPrep> {
  return {
    before: await snapshotRunScripts($, command, background, powershell),
    start: await startDir($, command, powershell, background),
    powershell,
    background,
  }
}

/**
 * Runs a shell command (`run`, once the guard has let it through) and queues what it wrote for review:
 * just before it runs, git's look at the repositories it may touch (`lookBefore`, only when the guess can't
 * be sure); once it is done, the guess's names with git's list in their place (`rememberShellWrites`).
 * `said`: the line the guard put on the status line, which nothing here covers.
 */
export async function runShell<R extends { deny?: unknown; result?: unknown }>($: EngineInterface, command: string, prep: ShellPrep, run: () => Promise<R>, budgetLeft: () => number, said?: string, agentId?: string): Promise<R> {
  // The hook's budget counts a look's wait for the clock: the look before gets half of what is left past
  // `BUDGET_KEPT_MS`, so the look after still has time (the command itself doesn't count).
  const seenBefore = await lookInTime($, 'before the command', (budgetLeft() - BUDGET_KEPT_MS) / 2, stop => lookBefore($, command, prep.powershell, prep.background, prep.before, stop), stop => stepsOf(stop, 'before'))
  if (prep.background) backgroundAt = Date.now() // it runs now, past its call
  let result: R
  try {
    result = await asWriter(run)
  } catch (err) {
    // The command's own call failed beneath: what it wrote can't be known. What failed before is recorded.
    if (seenBefore !== undefined && seenBefore.failed.length > 0) {
      await recordLook($, { failed: 'after the command: not looked at (the command failed beneath)', ...failedBefore(seenBefore), steps: { before: seenBefore.steps }, ...(seenBefore.dropped > 0 ? { stepsDropped: seenBefore.dropped } : {}) })
    }
    throw err
  }
  return rememberShellWrites($, result, command, prep.before, prep.powershell, budgetLeft, said, agentId, prep.start, seenBefore)
}
