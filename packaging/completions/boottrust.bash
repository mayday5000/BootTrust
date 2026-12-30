# Bash completion for BootTrust Toolkit (boottrust CLI)
# Install to: /usr/share/bash-completion/completions/boottrust

_boottrust_complete() {
    local cur prev words cword
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local subcommands="audit-nvram diff-audit audit-fw capsule tcg-log pcr-diff pcr7-diff vars-timestamps correlate verify init-certs sign-auth sign-db sign-pe cosign extract-sig extract-esl hash tamper enroll-vars qemu qemu-iso download-iso patch-iso patch-winpe build-win32 build-uefi deploy check-deps lab test version help"

    if [ "$COMP_CWORD" -eq 1 ]; then
        # shellcheck disable=SC2207
        COMPREPLY=( $(compgen -W "$subcommands" -- "$cur") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        audit-fw)
            if [ "$COMP_CWORD" -eq 2 ]; then
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "inspect diff --help" -- "$cur") )
            else
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
            fi
            ;;
        capsule)
            if [ "$COMP_CWORD" -eq 2 ]; then
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "build inspect verify --help" -- "$cur") )
            else
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "--payload --cert --key --out --version --min-version --json --help" -- "$cur") )
            fi
            ;;
        verify)
            if [ "$COMP_CWORD" -eq 2 ]; then
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "p7b x509 esl cms auth vars-timestamps tcg-log pcr7-diff audit-nvram diff-audit correlate-telemetry --help" -- "$cur") )
            fi
            ;;
        lab)
            if [ "$COMP_CWORD" -eq 2 ]; then
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "list custom_key_iso_enforcement bootloader_rollback_and_dbx nvram_posture_and_pkfail_audit bootnext_and_driver_persistence shim_sbat_mok_chain option_rom_and_dma_guard authenticode_parser_differentials audit_deployed_modes_and_capsules auth2_anti_replay_and_key_rotation cross_layer_telemetry_correlation" -- "$cur") )
            else
                # shellcheck disable=SC2207
                COMPREPLY=( $(compgen -W "--live --help" -- "$cur") )
            fi
            ;;
        deploy)
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "--check --dry-run --json --install --mode --profile --init-certs --force-certs --verify --uefi-only --help" -- "$cur") )
            ;;
        check-deps)
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "--profile --json --help" -- "$cur") )
            ;;
        qemu)
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "--ms-keys --empty-keys --reset-vars --arch --option-rom --iommu --vbs --nested --no-tpm --no-smm --nographic --dry-run --help" -- "$cur") )
            ;;
        audit-nvram)
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "--ref-dbx --catalog --json --sarif --help" -- "$cur") )
            ;;
        *)
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -f -- "$cur") )
            ;;
    esac
}

complete -o default -F _boottrust_complete boottrust
