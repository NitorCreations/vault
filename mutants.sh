#!/bin/bash
set -eo pipefail

# Run cargo-mutants on the nitor-vault library, or only on the lines changed in a git diff.
# Uses cargo-nextest through .cargo/mutants.toml and writes output under target/mutants/ by default.

# Import common functions
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=./common.sh
source "$DIR/common.sh"

JOBS_DEFAULT=4
JOBS="${CARGO_MUTANTS_JOBS:-$JOBS_DEFAULT}"
OUTPUT_ROOT="target/mutants"
DIFF_MODE=false
DIFF_REF=""
LIST_ONLY=false
ITERATE=false

USAGE="Usage: $0 [OPTIONS]

Run cargo-mutants on the files listed in .cargo/mutants.toml, or only on the lines changed in a git diff.

OPTIONS: All options are optional
  -h | --help
    Display these instructions.

  -d | --diff [REF]
    Mutate only code touched by git diff against HEAD, or against REF...HEAD when REF is given.

  -l | --list
    List generated mutants without building or running tests.

  -j | --jobs <N>
    Number of parallel cargo-mutants workers. Defaults to $JOBS_DEFAULT or CARGO_MUTANTS_JOBS.

  -i | --iterate
    Skip mutants that were already caught in previous runs in the same output directory.

  -o | --output <DIR>
    Root directory for mutants.out folders. Defaults to $OUTPUT_ROOT.

  -v | --verbose
    Display commands being executed.
"

# Print the usage text with an error message and exit.
print_usage_and_exit() {
  echo "$USAGE"
  print_error_and_exit "$1"
}

# Parse command line options into the global settings.
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -h | --help)
        echo "$USAGE"
        exit 0
        ;;
      -d | --diff)
        DIFF_MODE=true
        if [ $# -ge 2 ] && [[ "$2" != -* ]]; then
          DIFF_REF="$2"
          shift
        fi
        ;;
      -l | --list)
        LIST_ONLY=true
        ;;
      -j | --jobs)
        [ $# -ge 2 ] || print_usage_and_exit "Missing value for $1"
        [[ "$2" =~ ^[1-9][0-9]*$ ]] || print_usage_and_exit "$1 needs a positive whole number, got '$2'"
        JOBS="$2"
        shift
        ;;
      -i | --iterate)
        ITERATE=true
        ;;
      -o | --output)
        [ $# -ge 2 ] || print_usage_and_exit "Missing value for $1"
        OUTPUT_ROOT="$2"
        shift
        ;;
      -v | --verbose)
        set -x
        ;;
      *)
        print_usage_and_exit "Unknown option: $1"
        ;;
    esac
    shift
  done
}

# Verify that cargo-mutants and cargo-nextest are available on PATH.
require_mutant_tools() {
  if [ -z "$(command -v cargo-mutants)" ]; then
    print_error_and_exit "cargo-mutants not found in path. Install it with: cargo install --locked cargo-mutants"
  fi
  if [ -z "$(command -v cargo-nextest)" ]; then
    print_error_and_exit "cargo-nextest not found in path. Install it with: cargo install --locked cargo-nextest"
  fi
}

parse_args "$@"
require_mutant_tools
cd "$REPO_ROOT"

args=()
output_dir="$OUTPUT_ROOT/all"

if [ "$DIFF_MODE" = true ]; then
  diff_file=$(mktemp "${TMPDIR:-/tmp}/vault-mutants.XXXXXX.diff")
  # shellcheck disable=SC2064
  trap "rm -f '$diff_file'" EXIT
  if [ -n "$DIFF_REF" ]; then
    git diff "$DIFF_REF...HEAD" > "$diff_file"
  else
    git diff HEAD > "$diff_file"
  fi
  if [ ! -s "$diff_file" ]; then
    print_yellow "No diff lines found for cargo-mutants"
    exit 0
  fi
  args+=(--in-diff "$diff_file")
  output_dir="$OUTPUT_ROOT/diff"
fi

if [ "$LIST_ONLY" = true ]; then
  cargo mutants "${args[@]}" --list
  exit 0
fi

mkdir -p "$output_dir"
args+=(-j "$JOBS" -o "$output_dir")
if [ "$ITERATE" = true ]; then
  args+=(--iterate)
fi

print_magenta "Running cargo-mutants"
cargo mutants "${args[@]}"
print_green "Mutation testing completed"
