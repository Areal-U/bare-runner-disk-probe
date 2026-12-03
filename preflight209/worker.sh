#!/usr/bin/env bash
# Ordinary, read-only compiler VM; only encrypted transfer material leaves it.
set -euo pipefail
case "$#:${1:-}" in
  0:) verify_source=false ;;
  1:--verify-inputs)
    [[ ${GITHUB_REF:-} == refs/heads/bare-personal-2.0.10-preflight.1 &&
       ${R28_SLOT:-} == 1 && -z ${R28_PARENT_RUN:-} && -z ${R28_COLLECTION_CLAIM:-} &&
       -z ${GH_TOKEN:-} && -z ${GITHUB_TOKEN:-} ]]
    verify_source=true ;;
  *) exit 2 ;;
esac
[[ ${BARE_GENERATION:-} == 2.0.10 && ${R209_APT_SCOPED:-} == true ]]
# Both entries consume the same fixed release and source preparation.
if [[ $verify_source == true ]]; then
  python3 preflight209/campaign.py guard verify-inputs
else
  python3 preflight209/campaign.py guard build-apk
fi
repo=$PWD
work=$RUNNER_TEMP/bare-official
ex=$work/exchange
stage=$ex/slot209
cd "$work"
umask 077
mkdir -m 0700 "$stage"
cp -R "$repo/preflight28" "$ex/"
cp "$repo/checkpoint.py" "$repo/build_trial.py" "$repo/preflight28/limits/guard.py" "$ex/"
chmod -R a+rX "$ex/preflight28"
chmod a+r "$ex/checkpoint.py" "$ex/build_trial.py" "$ex/guard.py"
export DEPOT_TOOLS_UPDATE=0 DEPOT_TOOLS_METRICS=0 PYTHONDONTWRITEBYTECODE=1
if [[ $verify_source == false ]]; then
  if ! command -v age >/dev/null; then
    sudo apt-get -qq -o Acquire::Retries=2 update
    sudo apt-get -qq --no-install-recommends install -y age
  fi
  install -m 0755 "$(command -v age)" "$ex/age"
  worker_start=$(cat "$RUNNER_TEMP/bare-probe-start")
  [[ $R209_FALLBACK_SECONDS =~ ^[1-9][0-9]{0,4}$ ]]
  (( R209_FALLBACK_SECONDS >= 15*60 && R209_FALLBACK_SECONDS < 350*60 ))
  [[ $R209_COMPILE_DISK_FLOOR =~ ^[1-9][0-9]{9,11}$ ]]
  (( R209_COMPILE_DISK_FLOOR >= 20*1024**3 ))
  # Both VMs must still exist while the cache confirmation is outstanding.
  worker_cutoff=$(( worker_start + 350*60 ))
  (( R209_SENDER_UNTIL <= worker_cutoff )) || export R209_SENDER_UNTIL=$worker_cutoff
fi
ctx=(docker compose exec -T -w /work/chromium/src -e DEPOT_TOOLS_UPDATE -e DEPOT_TOOLS_METRICS -e PYTHONDONTWRITEBYTECODE
     -e R28_PARENT_RUN -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT -e GITHUB_SHA -e R28_SLOT -e R28_HEAD_SHA
     -e R28_PARENT_MANIFEST -e R28_PARENT_MANIFEST_SHA -e R28_PARENT_SHA -e R28_PARENT_IDENTITY -e R209_GENESIS -e R28_COLLECTION_CLAIM
     -e R209_SENDER_UNTIL -e R209_FALLBACK_SECONDS)
args=()
if (( R28_SLOT > 1 )); then
  python3 -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["source"],sys.stdout)' "$RUNNER_TEMP/r28-normal/input.json" > "$stage/parent.json"
  mv "$RUNNER_TEMP/r28-normal/checkpoint.tar.zst" "$stage/parent.tar.zst"
  args=(--record /exchange/slot209/parent.json)
fi
bash "$repo/preflight209/transfer_access.sh" input
prepare=("${ctx[@]}" chromium-builder python3 /exchange/r209/segment.py prepare "${args[@]}")
"${prepare[@]}"
if [[ $verify_source == true ]]; then
  "${ctx[@]}" chromium-builder python3 /exchange/r209/verify_inputs.py sample /exchange/slot209
  destination=$RUNNER_TEMP/bare-210-input-check
  mkdir -m 0700 "$destination"
  for file in receipt.json sample.tar.zst; do
    "${ctx[@]}" chromium-builder cat "/exchange/slot209/$file" > "$destination/$file"
  done
  output_sha=$(sha256sum "$destination/receipt.json" | cut -d' ' -f1)
  echo "receipt_sha=$output_sha" >> "$GITHUB_OUTPUT"
  exit 0
fi
# Both checks use the same container, Python, Java, pinned SDK and age binary.
apk_python() {
  "${ctx[@]}" chromium-builder bash -euc '
    export JAVA_HOME="$PWD/third_party/jdk/current"
    export PATH="/exchange:$JAVA_HOME/bin:$PATH"
    exec python3 "$@"
  ' bash "$@"
}
sdk=third_party/android_sdk/public/build-tools/37.0.0
if [[ ${R28_PARENT_RUN:-} == 46917388059 && $R28_SLOT == 6 ]]; then
  apk_python /exchange/r209/qc_runtime.py "$sdk" chrome/browser/resources/bare/ublock_origin.crx
fi
# Both VMs' actual hosted starts bound the tail. Never take packing, upload
# retry, acquisition or independent full readback minutes for compilation.
end=$(( R209_SENDER_UNTIL - 45*60 - R209_FALLBACK_SECONDS ))
remaining=$(( end - $(date +%s) ))
(( remaining >= 600 ))
phase=seed
(( R28_SLOT == 1 )) || phase=restore
echo "R209_CONTROLLER_START slot=$R28_SLOT utc=$(date -u +%FT%TZ) allowed_seconds=$remaining command=autoninja target=chrome_public_apk"
"${ctx[@]}" -e "COMPILE_STOP_EPOCH=$end" chromium-builder python3 /exchange/build_trial.py --phase "$phase" \
    --result /exchange/slot209/trial.json --log /exchange/slot209/trial.log --production --jobs 2 \
    --seconds "$remaining" --min-free-bytes "$R209_COMPILE_DISK_FLOOR" --max-output-bytes "$((18*1024**3))"
container=$(docker compose ps -q chromium-builder)
[[ -n $container ]]
volume=$(docker inspect "$container" --format '{{range .Mounts}}{{if eq .Destination "/work"}}{{.Name}}{{end}}{{end}}')
[[ -n $volume ]]
mapfile -t users < <(docker ps --filter "volume=$volume" --format '{{.ID}}')
[[ ${#users[@]} == 1 && $container == "${users[0]}"* ]]
docker stop --time 20 "$container" >/dev/null
[[ $(docker inspect "$container" --format '{{.State.Running}}') == false ]]
docker start "$container" >/dev/null
"${ctx[@]}" chromium-builder python3 /exchange/r209/segment.py close
bash "$repo/preflight209/transfer_access.sh" result kind
case "$(cat "$stage/kind")" in
  checkpoint)
    bash "$repo/preflight209/transfer_access.sh" result next.tar.zst proof.json
    cd "$repo"
    python3 -c 'import json,sys; print("next_has_headroom="+str(json.load(open(sys.argv[1]))["next_has_headroom"]).lower())' "$stage/proof.json" >> "$GITHUB_OUTPUT"
    id=$(sha256sum "$stage/proof.json" | cut -d' ' -f1)
    python3 preflight28/bridge/normal.py seal "$stage/next.tar.zst" --identity "$id" --proof-sha "$id"
    ;;
  apk)
    apk_python /exchange/r209/owner_apk.py seal --apk out/Bare/apks/ChromePublic.apk --report /exchange/slot209/trial.json \
      --sdk "$sdk" --run "$GITHUB_RUN_ID" --head "$R28_HEAD_SHA" --slot "$R28_SLOT" \
      --parent "$R28_PARENT_SHA" --claim "$R28_COLLECTION_CLAIM" --out /exchange/slot209/owner
    bash "$repo/preflight209/transfer_access.sh" sealed
    ;;
  *) exit 1 ;;
esac
echo "kind=$(cat "$stage/kind")" >> "$GITHUB_OUTPUT"
