[Components]
  # Appended inside an explicit [Components] block in MdeModulePkg/MdeModulePkg.dsc.
  # Both build_uefi.sh and deploy_uefi_apps.sh insert a dedicated [Components]
  # section when these entries are absent so they never land inside [BuildOptions].
  MdeModulePkg/Application/SecureManagerApp/SecureManagerApp.inf
  MdeModulePkg/Application/SignatureParserApp/SignatureParserApp.inf
  MdeModulePkg/Application/LabShimApp/LabShimApp.inf
