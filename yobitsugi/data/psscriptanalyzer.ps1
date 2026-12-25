# Runs PSScriptAnalyzer's security rules over the files given as arguments, and
# prints a JSON array. The other rules are about style.
if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
    [Console]::Error.WriteLine('PSScriptAnalyzer module is not installed')
    exit 9
}
$ErrorActionPreference = 'Stop'
# Passing settings explicitly also keeps the analyzer from loading the scanned
# repo's PSScriptAnalyzerSettings.psd1, which can point to code to run.
$settings = @{
    IncludeRules = @(
        'PSAvoidUsingAllowUnencryptedAuthentication'
        'PSAvoidUsingBrokenHashAlgorithms'
        'PSAvoidUsingComputerNameHardcoded'
        'PSAvoidUsingConvertToSecureStringWithPlainText'
        'PSAvoidUsingInvokeExpression'
        'PSAvoidUsingPlainTextForPassword'
        'PSAvoidUsingUsernameAndPasswordParams'
        'PSUsePSCredentialType'
    )
}
$found = foreach ($file in $args) {
    # -Path expands wildcards, and [ ] are legal in file names.
    $path = [Management.Automation.WildcardPattern]::Escape($file)
    Invoke-ScriptAnalyzer -Path $path -Settings $settings |
        Select-Object RuleName, @{ n = 'Severity'; e = { "$($_.Severity)" } }, @{ n = 'File'; e = { $file } }, Line, Message
}
ConvertTo-Json -InputObject @($found) -Depth 3
