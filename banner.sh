#!/bin/bash
# MetaPEAS — Banner
# ASCII art + attribution box. Colors respect NO_COLOR.
# Usable both as a library (print_banner) and as a standalone script.

B_GREEN=$'\033[1;32m'
B_CYAN=$'\033[1;36m'
B_WHITE=$'\033[1;37m'
B_YELLOW=$'\033[1;33m'
B_DIM=$'\033[2m'
B_RESET=$'\033[0m'

if [[ "${NO_COLOR:-0}" == "1" ]] || [[ -n "${NO_COLOR:-}" ]]; then
  B_GREEN=''; B_CYAN=''; B_WHITE=''; B_YELLOW=''; B_DIM=''; B_RESET=''
fi

print_banner() {
  local version="${1:-0.2.0}"
  (( QUIET )) && return

  local width=44 dash="" pad_l pad_r i
  for ((i = 0; i < width; i++)); do dash+="─"; done

  local row1="MetaPEAS — Automated DFIR Analysis Tool"
  local row2="v${version}  By: Whilmar Bitoco"
  local r1 r2

  pad_l=$(( (width - ${#row1}) / 2 )); pad_r=$(( width - ${#row1} - pad_l ))
  r1=$(printf '%*s%s%*s' "$pad_l" "" "$row1" "$pad_r" "")

  pad_l=$(( (width - ${#row2}) / 2 )); pad_r=$(( width - ${#row2} - pad_l ))
  r2=$(printf '%*s%s%*s' "$pad_l" "" "$row2" "$pad_r" "")

  printf '%b\n' \
    "${B_GREEN}███╗   ███╗███████╗████████╗ █████╗ ██████╗ ███████╗ █████╗ ███████╗${B_RESET}" \
    "${B_WHITE}████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██╔════╝${B_RESET}" \
    "${B_CYAN}██╔████╔██║█████╗     ██║   ███████║██████╔╝█████╗  ███████║███████╗${B_RESET}" \
    "${B_GREEN}██║╚██╔╝██║██╔══╝     ██║   ██╔══██║██╔═══╝ ██╔══╝  ██╔══██║╚════██║${B_RESET}" \
    "${B_YELLOW}██║ ╚═╝ ██║███████╗   ██║   ██║  ██║██║     ███████╗██║  ██║███████║${B_RESET}" \
    "${B_GREEN}╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝╚══════╝${B_RESET}" \
    "" \
    "${B_DIM}              ┌${dash}┐${B_RESET}" \
    "${B_DIM}              │${r1}│${B_RESET}" \
    "${B_DIM}              │${r2}│${B_RESET}" \
    "${B_DIM}              └${dash}┘${B_RESET}" \
    ""
}

# Standalone execution
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  print_banner "$@"
fi