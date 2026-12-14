#!/bin/sh
# A stand-in for `sequencer_service setup <home> ...` in the golden tests:
# it records how it was called (argv, umask, the environment the module
# gives it) in <home>/fake-setup.txt and marks the home set up with a
# sequencer_config.json, as the real binary would.
home="$2"
{
  echo "argv:"
  for a in "$@"; do printf '  %s\n' "$a"; done
  echo "umask: $(umask)"
  echo "RUST_LOG: ${RUST_LOG-<unset>}"
  echo "SEQUENCER_ variables: $(env | grep -c '^SEQUENCER_')"
  echo "PATH ends with: ${PATH##*:}"
} > "$home/fake-setup.txt"
echo '{}' > "$home/sequencer_config.json"
