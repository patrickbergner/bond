# Input that is wrong, and has to be refused rather than worked around.
#
# The premise of this tool is that the storage cannot be trusted, and the
# reader's job when something does not add up is to say so. Every step here
# checks a refusal: that it happens, that it is loud, and that the message
# gives the person on the other end of it somewhere to go.

src="$CASE_TMP/data"
out="$CASE_TMP/output"
work="$CASE_TMP/work"
cfg="$CASE_TMP/config.json"

gen_tree "$src" 512

config_new "$out" "$work"
config_setting '"encryptionMethod": "PROMPT_KEYPHRASE"'
config_target vault "$src"
config_write "$cfg"
bond_ok backup --config "$cfg" --passphrase-env BOND_TEST_PASS
container="$(container_in "$out")"

# ---------------------------------------------------------------------------
# Secrets that are not the secret

step "a wrong passphrase is refused, and the refusal names what the container takes"
export BOND_WRONG="not the passphrase, and never was"
bond_fail list "$container" --passphrase-env BOND_WRONG
expect_err "wrong passphrase or key"
expect_err "passphrase"

step "a wrong passphrase is refused before a byte of payload is read"
# A restore that got as far as writing files before noticing would be worse
# than one that never started: half a tree is harder to reason about than none.
bond_fail restore "$container" --to "$CASE_TMP/restored-wrong" --passphrase-env BOND_WRONG
[ -z "$(find "$CASE_TMP/restored-wrong" -type f 2>/dev/null)" ] ||
    fail "a restore under the wrong passphrase wrote files before it gave up"

step "an environment variable that is not set is different from one that is empty"
unset BOND_UNSET 2>/dev/null || true
bond_fail list "$container" --passphrase-env BOND_UNSET
expect_err "is not set"
export BOND_EMPTY=""
bond_fail list "$container" --passphrase-env BOND_EMPTY
expect_err "is empty"

step "an empty passphrase file is refused rather than treated as a passphrase"
: >"$CASE_TMP/empty-pass.txt"
bond_fail list "$container" --passphrase-file "$CASE_TMP/empty-pass.txt"
expect_err "is empty"

step "a passphrase file that does not exist says which one"
bond_fail list "$container" --passphrase-file "$CASE_TMP/no-such-file.txt"
expect_err "reading the passphrase file"

step "a passphrase file is read as its first line, so a trailing newline is not part of the secret"
printf '%s\n' "$BOND_TEST_PASS" >"$CASE_TMP/pass.txt"
bond_ok list "$container" --passphrase-file "$CASE_TMP/pass.txt"

step "a passphrase file is text, in whichever encoding the editor or the shell saved it"
# "..." > pass.txt in Windows PowerShell writes UTF-16, and some editors put a
# mark in front of UTF-8. The passphrase is what the file says and not its bytes:
# the day the file is gone, it is typed.
printf '\357\273\277%s\r\n' "$BOND_TEST_PASS" >"$CASE_TMP/pass-marked.txt"
bond_ok list "$container" --passphrase-file "$CASE_TMP/pass-marked.txt"
{
    printf '\377\376'
    printf '%s\n' "$BOND_TEST_PASS" | od -An -v -tx1 | tr -s ' ' '\n' | grep . | while read -r byte; do
        printf "\\x$byte\\000"
    done
} >"$CASE_TMP/pass-utf16.txt"
bond_ok list "$container" --passphrase-file "$CASE_TMP/pass-utf16.txt"

step "a passphrase on the command line works, and warns that it should not have been"
bond_ok list "$container" --passphrase "$BOND_TEST_PASS"
expect_err "visible to other processes"

# ---------------------------------------------------------------------------
# Files that are not containers

step "a file of random bytes is not a container, and is not treated as one"
head -c 200000 /dev/urandom >"$CASE_TMP/noise.bond"
bond_fail inspect "$CASE_TMP/noise.bond"
bond_fail verify "$CASE_TMP/noise.bond" --passphrase-env BOND_TEST_PASS
bond_fail restore "$CASE_TMP/noise.bond" --to "$CASE_TMP/restored-noise" --passphrase-env BOND_TEST_PASS

step "an empty file is not a container either"
: >"$CASE_TMP/empty.bond"
bond_fail inspect "$CASE_TMP/empty.bond"

step "a container that does not exist says so, rather than saying nothing"
bond_fail inspect "$CASE_TMP/never-existed.bond"
bond_fail verify "$CASE_TMP/never-existed.bond" --quick
expect_err "does not exist"

step "a truncated container is refused by every command that reads it"
cp "$container" "$CASE_TMP/short.bond"
truncate_by "$CASE_TMP/short.bond" 60000
bond_fail verify "$CASE_TMP/short.bond" --passphrase-env BOND_TEST_PASS
bond_fail restore "$CASE_TMP/short.bond" --to "$CASE_TMP/restored-truncated" --passphrase-env BOND_TEST_PASS

step "one destroyed header copy is survived, because the mirror at the end is the other one"
cp "$container" "$CASE_TMP/one-header.bond"
poke "$CASE_TMP/one-header.bond" 0 512
bond_ok inspect "$CASE_TMP/one-header.bond" --passphrase-env BOND_TEST_PASS
expect_out "the header at the front is damaged; the mirror at the end was used"

step "both header copies destroyed is refused loudly, with nothing salvaged in silence"
cp "$CASE_TMP/one-header.bond" "$CASE_TMP/headless.bond"
poke "$CASE_TMP/headless.bond" $(( $(file_bytes "$CASE_TMP/headless.bond") - 4096 )) 512
bond_fail inspect "$CASE_TMP/headless.bond"
bond_fail restore "$CASE_TMP/headless.bond" --to "$CASE_TMP/restored-headless" --passphrase-env BOND_TEST_PASS

# ---------------------------------------------------------------------------
# Control files that are wrong

step "an unknown key in the control file is an error, not something ignored"
config_new "$out" "$work"
config_setting '"compressionLevel": 3'
config_setting '"compresionLevel": 3'
config_target vault "$src"
config_write "$cfg"
bond_fail backup --config "$cfg" --passphrase-env BOND_TEST_PASS
expect_err "compresionLevel"

step "a key given twice is an error as well: JSON would keep the last one and say nothing"
config_new "$out" "$work"
config_target vault "$src" '"excludedPaths": ["one"], "excludedPaths": ["two"]'
config_write "$cfg"
bond_fail backup --config "$cfg" --passphrase-env BOND_TEST_PASS
expect_err "excludedPaths"
expect_err "given twice"

step "a control file that is not JSON at all says where it went wrong"
echo 'targets: everything' >"$cfg"
bond_fail backup --config "$cfg"

step "a control file named but not there stops the run and names the file"
# Recorded as it behaves: this is exit 1 rather than the 2 that a control file
# found in none of the default places produces. The two are different questions
# – one is a mistake in the command, the other is a file that is missing – so
# the difference is defensible; the test is here to notice if it changes.
bond_fail backup --config "$CASE_TMP/no-such-config.json"
expect_err "no-such-config.json"

step "with no control file anywhere, bond says where it looked"
mkdir -p "$CASE_TMP/nowhere"
( cd "$CASE_TMP/nowhere" && "$BOND" backup ) >"$CASE_TMP/.nowhere-out" 2>"$CASE_TMP/.nowhere-err" && \
    fail "a backup with no control file anywhere should not have succeeded"
grep -q 'no control file found' "$CASE_TMP/.nowhere-err" ||
    fail "the message did not say that no control file was found: $(cat "$CASE_TMP/.nowhere-err")"

step "a backup that would read what it writes is refused, with the line that settles it"
inside="$CASE_TMP/own-source"
mkdir -p "$inside"
echo 'content' >"$inside/file.txt"
config_new "$inside/backups" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target own "$inside"
config_write "$cfg"
bond_fail backup --config "$cfg" --dry-run
expect_out '"excludedPaths": [ "backups" ]'
bond_fail backup --config "$cfg"
expect_out '"excludedPaths": [ "backups" ]'
assert_missing "$inside/backups"
config_new "$inside/backups" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target own "$inside" '"excludedPaths": [ "backups" ]'
config_write "$cfg"
bond_ok backup --config "$cfg"
container_in "$inside/backups" >/dev/null

step "a source path that does not exist stops the run and names the path"
config_new "$out" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target ghost "$CASE_TMP/there-is-no-such-directory"
config_write "$cfg"
bond_fail backup --config "$cfg"
expect_out_path "there-is-no-such-directory"

step "a target id the format does not allow is refused when the control file is read"
config_new "$out" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target 'not a valid id' "$src"
config_write "$cfg"
bond_fail backup --config "$cfg"

# ---------------------------------------------------------------------------
# Sources that cannot be read

step "an unreadable path fails the run, and --ignore-errors backs up the rest while still failing"
# On Windows a directory whose name ends in a space is the easy way to make a
# path the system will not open: MSYS creates it, and the Win32 API then cannot
# find it. Where that trick does not work, the step has nothing to test and
# says so rather than passing vacuously.
awkward_src="$CASE_TMP/partly-readable"
mkdir -p "$awkward_src/fine"
echo 'readable' >"$awkward_src/fine/ok.txt"

# Two candidates, because no single trick works on both platforms: a directory
# with its permissions taken away, which POSIX honours, and one whose name ends
# in a space, which the Win32 API cannot open at all. Whether either of them
# really is unreadable is decided by asking BOND rather than by asking the
# shell – on Windows, MSYS can happily stat a path the Win32 API cannot open,
# so a shell-side test says yes exactly where the tool says no.
mkdir -p "$awkward_src/no-permission" 2>/dev/null || true
echo 'hidden' >"$awkward_src/no-permission/secret.txt" 2>/dev/null || true
chmod 000 "$awkward_src/no-permission" 2>/dev/null || true
mkdir "$awkward_src/trailing space " 2>/dev/null || true

config_new "$CASE_TMP/output-partial" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target partial "$awkward_src"
config_write "$cfg"
bond backup --config "$cfg"

if [ "$BOND_STATUS" -ne 0 ] && printf '%s' "$BOND_OUT" | grep -q 'could not be read'; then
    expect_out "use --ignore-errors to back up what is readable anyway"
    [ "$(find "$CASE_TMP/output-partial" -name '*.bond' 2>/dev/null | grep -c . || true)" -eq 0 ] ||
        fail "a backup that failed on an unreadable path left a container behind"

    step "--ignore-errors stores what can be read, and the run still fails so nobody calls it complete"
    bond_fail backup --config "$cfg" --ignore-errors
    partial="$(container_in "$CASE_TMP/output-partial")"
    bond_ok verify --allow-unencrypted "$partial"
    expect_out "OK"

    step "and what it did store comes back"
    # The restore itself may be refused: a directory named with a trailing
    # space can be enumerated on Windows even though it cannot be opened, so
    # the entry reaches the container and the extraction policy then declines
    # to write a path the filesystem would silently rename. Either answer is
    # right. Writing the readable file to the wrong name would not be.
    bond restore --allow-unencrypted "$partial" --to "$CASE_TMP/restored-partial"
    if [ "$BOND_STATUS" -ne 0 ]; then
        expect_err "ends in a space or dot, which Windows silently strips"
    fi
    assert_exists "$CASE_TMP/restored-partial/partly-readable/fine/ok.txt"
    cmp -s "$CASE_TMP/restored-partial/partly-readable/fine/ok.txt" "$awkward_src/fine/ok.txt" ||
        fail "the one file that was readable did not come back intact"
else
    printf '    (nothing on this machine could be made unreadable, so --ignore-errors was not exercised)\n'
fi
chmod 755 "$awkward_src/no-permission" 2>/dev/null || true

# ---------------------------------------------------------------------------

step "restoring over existing files is refused, and --overwrite is the way to mean it"
bond_ok restore "$container" --to "$CASE_TMP/restored-twice" --passphrase-env BOND_TEST_PASS
bond_fail restore "$container" --to "$CASE_TMP/restored-twice" --passphrase-env BOND_TEST_PASS
bond_ok restore "$container" --to "$CASE_TMP/restored-twice" --overwrite --passphrase-env BOND_TEST_PASS
assert_trees_equal "$src" "$CASE_TMP/restored-twice/data"

step "picking something that is not in the backup is an error, and nothing is written"
bond_fail restore "$container" --to "$CASE_TMP/restored-nothing" --include data/no-such-directory --passphrase-env BOND_TEST_PASS
expect_err "data/no-such-directory"
assert_missing "$CASE_TMP/restored-nothing"

step "a destination whose parent does not exist is created rather than refused"
bond_ok restore "$container" --to "$CASE_TMP/a/b/c/restored" --passphrase-env BOND_TEST_PASS
assert_trees_equal "$src" "$CASE_TMP/a/b/c/restored/data"

step "a name the filesystem would silently rename is never written under the renamed name"
# The extraction policy's job is that a path in a container either comes out as
# itself or does not come out at all. The stripped form appearing on disk would
# be the worst kind of success: a restore that reported no problem and put the
# file somewhere else.
if [ -d "$CASE_TMP/restored-partial" ]; then
    assert_missing "$CASE_TMP/restored-partial/partly-readable/trailing space"
fi

# ---------------------------------------------------------------------------
# Refusals that protect a backup that already exists

step "removing the plaintext slot of a NONE container is refused, because it does not encrypt anything"
# The tempting reading of "remove the plaintext slot" is "encrypt this backup
# now". It is not: the master key was in the file when it was written, so every
# copy taken before today still opens. Doing it would also leave the header
# advertising NONE for a container that no longer has a plaintext slot, because
# a key change rewrites the slot table and never the header.
plain_out="$CASE_TMP/output-plaintext"
config_new "$plain_out" "$work"
config_setting '"encryptionMethod": "NONE"'
config_target plain "$src"
config_write "$cfg"
bond_ok backup --config "$cfg"
plain="$(container_in "$plain_out")"

bond_with_stdin "too short" keys add "$plain" --allow-unencrypted --new-passphrase --label "added later"
[ "$BOND_STATUS" -eq 1 ] || fail "a nine-character passphrase was accepted for a new slot (exit $BOND_STATUS)"
expect_err "at least 12 characters"

bond_with_stdin "a second key, added later" keys add "$plain" --allow-unencrypted --new-passphrase --label "added later"
[ "$BOND_STATUS" -eq 0 ] || fail "adding a passphrase slot to a NONE container exited $BOND_STATUS"

bond_fail keys remove "$plain" --allow-unencrypted --slot 0 --yes
expect_err "bond rekey"

step "and the container still opens afterwards"
bond_ok verify --allow-unencrypted "$plain"
expect_out "OK"

# Publishing over an occupied namespace is not driven from here. Container
# names carry a timestamp, so a second run never lands on the first one's name,
# and manufacturing the collision would mean predicting that timestamp. The
# refusal and the message that names every file in the way are proved in
# internal/container's publication tests instead.

# ---------------------------------------------------------------------------
# The plaintext slot is never taken on the container's word. The slot table is
# read before anything authenticates it, so whoever stores the file decides
# whether it lists one. This container has a plaintext slot and a passphrase
# slot: exactly what a substituted backup would look like.
step "without the opt-in it asks for a key like any other container, and restores nothing"
bond_fail verify "$plain"
expect_err "passphrase"
bond_fail restore "$plain" --to "$CASE_TMP/restored-unasked"
[ ! -e "$CASE_TMP/restored-unasked" ] || fail "a refused restore still wrote to its destination"

step "a passphrase that does not open it is not rescued by the plaintext slot"
BOND_WRONG="not the passphrase of any slot" bond_fail restore "$plain" --to "$CASE_TMP/restored-decoy" --passphrase-env BOND_WRONG
expect_err "wrong passphrase or key"
[ ! -e "$CASE_TMP/restored-decoy" ] || fail "a restore with the wrong passphrase wrote to its destination"

step "the opt-in and a key are one or the other"
BOND_SECOND="a second key, added later" bond_usage verify "$plain" --allow-unencrypted --passphrase-env BOND_SECOND
BOND_SECOND="a second key, added later" bond_ok verify "$plain" --passphrase-env BOND_SECOND

step "the opt-in does not open a container that is encrypted"
bond_fail verify "$container" --allow-unencrypted
expect_err "not unencrypted"
