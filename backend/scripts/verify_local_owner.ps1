# Native Windows Hello prompt for the desktop recovery tool. No application secrets.
param([switch] $CheckAvailability)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
Add-Type -AssemblyName System.Windows.Forms
$verifier = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.IsGenericMethod -and
    $_.GetGenericArguments().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -like 'IAsyncOperation?1'
} | Select-Object -First 1

function Wait-VerityVerification($Operation, [Type]$ReturnType) {
    $resultType = $ReturnType.GetGenericArguments()[0]
    $task = $asTask.MakeGenericMethod($resultType).Invoke($null, @($Operation))
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not $task.IsCompleted) {
        [Windows.Forms.Application]::DoEvents()
        if ($timer.Elapsed.TotalSeconds -ge 100) { throw 'Authentication timed out.' }
        Start-Sleep -Milliseconds 80
    }
    return $task.GetAwaiter().GetResult()
}

# Desktop apps need IUserConsentVerifierInterop with a parent HWND.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
[ComImport, Guid("39E050C3-4E74-441A-8DC0-B81104DF949C")]
[InterfaceType(ComInterfaceType.InterfaceIsIInspectable)]
interface IConsentVerifier {
    [return: MarshalAs(UnmanagedType.IInspectable)]
    object RequestVerificationForWindowAsync(
        IntPtr window, [MarshalAs(UnmanagedType.HString)] string message, ref Guid result);
}
public static class VerityConsent {
    public static void Check(object factory) {
        if (!(factory is IConsentVerifier)) throw new NotSupportedException();
    }
    public static object Verify(object factory, IntPtr hwnd, Guid iid) {
        return ((IConsentVerifier)factory).RequestVerificationForWindowAsync(hwnd,
            "Approve replacement of the local VerityID administrator authenticator.", ref iid);
    }
}
"@
$factory = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeMarshal]::GetActivationFactory($verifier)
[VerityConsent]::Check($factory)
$available = Wait-VerityVerification ($verifier::CheckAvailabilityAsync()) ($verifier.GetMethod('CheckAvailabilityAsync').ReturnType)
if ($available.ToString() -ne 'Available') { throw 'Windows Hello unavailable.' }
if ($CheckAvailability) { Write-Output 'Available'; exit 0 }
$window = New-Object System.Windows.Forms.Form
try {
    $window.Text = 'VerityID - Verify local ownership'
    $window.StartPosition = 'CenterScreen'
    $window.Width = 420
    $window.Height = 130
    $label = New-Object System.Windows.Forms.Label
    $label.Dock = 'Fill'
    $label.TextAlign = 'MiddleCenter'
    $label.Text = 'Complete the Windows Hello prompt to continue.'
    $window.Controls.Add($label)
    $window.Show()
    $window.Activate()
    $resultType = $verifier.GetMethod('RequestVerificationAsync').ReturnType
    $operation = [VerityConsent]::Verify($factory, $window.Handle, $resultType.GUID)
    $result = Wait-VerityVerification $operation $resultType
    if ($result.ToString() -ne 'Verified') { exit 1 }
    Write-Output 'Verified'
} finally {
    $window.Dispose()
}
