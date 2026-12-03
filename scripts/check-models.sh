#!/usr/bin/env bash
# Checks every ProVerif model in the repository (core/**/*.pv, vendor excluded).
#
# A model must print at least one query result, and every query must be "is true". A model inside a directory
# named "mutants" is a deliberately broken copy of a real model: at least one of its queries must be "is false",
# which shows that the real model's queries can fail at all.
#
# PROVERIF names the binary (default: proverif on PATH). CI builds ProVerif 2.05 from the upstream source.
set -euo pipefail

proverif=${PROVERIF:-proverif}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

models=()
while IFS= read -r -d '' model; do
	models+=("$model")
done < <(find "$root/core" -path "$root/core/vendor" -prune -o -name '*.pv' -type f -print0 | sort -z)

if [ ${#models[@]} -eq 0 ]; then
	echo "No formal models in core/."
	exit 0
fi

status=0
for model in "${models[@]}"; do
	rel=${model#"$root/"}
	if ! out=$(cd "$(dirname "$model")" && "$proverif" "$(basename "$model")" 2>&1); then
		echo "FAIL $rel: proverif exited with an error" >&2
		printf '%s\n' "$out" | tail -n 20 >&2
		status=1
		continue
	fi
	# ProVerif prints "Query … is true." for each query, or, when the model has restrictions, " - Query … is true."
	# in its summary only.
	results=$(printf '%s\n' "$out" | grep -E '^( - )?Query ' || true)
	if [ -z "$results" ]; then
		echo "FAIL $rel: no query results" >&2
		printf '%s\n' "$out" | tail -n 20 >&2
		status=1
		continue
	fi
	count=$(printf '%s\n' "$results" | wc -l | tr -d ' ')
	case "/$rel" in
	*/mutants/*)
		if printf '%s\n' "$results" | grep -q ' is false\.$'; then
			echo "ok   $rel: mutant refuted ($count queries)"
		else
			echo "FAIL $rel: no query of this mutant is false, so the real model's queries may be vacuous" >&2
			printf '%s\n' "$results" >&2
			status=1
		fi
		;;
	*)
		if printf '%s\n' "$results" | grep -qv ' is true\.$'; then
			echo "FAIL $rel: a query is not proved" >&2
			printf '%s\n' "$results" >&2
			status=1
		else
			echo "ok   $rel: $count queries true"
		fi
		;;
	esac
done
exit "$status"
