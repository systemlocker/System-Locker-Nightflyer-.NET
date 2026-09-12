using System.Buffers;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SystemLocker.Nightflyer;

public enum NightflyerFailure
{
    Configuration,
    Transport,
    InvalidResponse,
    InvalidSignature,
    InvalidToken,
    InvalidState,
    LocalFailure,
}

public sealed class NightflyerException : Exception
{
    public NightflyerException(NightflyerFailure failure, string message, int? httpStatus = null, TimeSpan? retryAfter = null)
        : base(message)
    {
        Failure = failure;
        HttpStatus = httpStatus;
        RetryAfter = retryAfter;
    }

    public NightflyerFailure Failure { get; }
    public int? HttpStatus { get; }
    public TimeSpan? RetryAfter { get; }
}

/// <summary>Injectable wall, suspend-inclusive monotonic, and boot-identity clock used by the authorization state machine.</summary>
public interface INightflyerClock
{
    DateTimeOffset UtcNow { get; }
    long MonotonicMilliseconds { get; }
    string BootIdentifier { get; }
}

public sealed class SystemNightflyerClock : INightflyerClock
{
    public static SystemNightflyerClock Instance { get; } = new();

    private readonly Lazy<string> _bootIdentifier;

    private SystemNightflyerClock()
    {
        _bootIdentifier = new Lazy<string>(ReadBootIdentifier, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

    public long MonotonicMilliseconds
    {
        get
        {
            if (OperatingSystem.IsLinux())
            {
                if (clock_gettime(ClockBoottime, out var value) != 0)
                    throw new NightflyerException(NightflyerFailure.LocalFailure, "The suspend-inclusive system clock is unavailable.");
                return checked(value.Seconds * 1000 + value.Nanoseconds / 1_000_000);
            }

            if (OperatingSystem.IsMacOS())
            {
                var ticks = mach_continuous_time();
                if (mach_timebase_info(out var timebase) == 0 && timebase.Denom != 0)
                {
                    return checked((long)((ticks * (decimal)timebase.Numer / timebase.Denom) / 1_000_000m));
                }
                throw new NightflyerException(NightflyerFailure.LocalFailure, "The suspend-inclusive system clock is unavailable.");
            }

            // A clock that stops during sleep would extend an offline lease.
            // Never silently substitute a non-suspend-inclusive counter.
            if (OperatingSystem.IsWindows()) return Environment.TickCount64;
            throw new NightflyerException(NightflyerFailure.LocalFailure, "A suspend-inclusive clock adapter is required on this platform.");
        }
    }

    public string BootIdentifier => _bootIdentifier.Value;

    private string ReadBootIdentifier()
    {
        if (OperatingSystem.IsWindows()
            && NativeLibrary.TryLoad(Path.Combine(Environment.SystemDirectory, "ntdll.dll"), out var library))
        {
            try
            {
                // SystemBootEnvironmentInformation provides a boot GUID that
                // is independent of UTC corrections. Resolve this optional NT
                // interface at runtime so unavailable versions fail safely.
                if (NativeLibrary.TryGetExport(library, "NtQuerySystemInformation", out var address))
                {
                    var query = Marshal.GetDelegateForFunctionPointer<QuerySystemInformation>(address);
                    if (query(90, out var boot, (uint)Marshal.SizeOf<BootEnvironment>(), out var length) >= 0
                        && length >= 16 && boot.Identifier != Guid.Empty)
                        return "windows-" + boot.Identifier.ToString("D");
                }
            }
            finally { NativeLibrary.Free(library); }
        }

        if (OperatingSystem.IsLinux())
        {
            try
            {
                var value = File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
                if (Guid.TryParse(value, out _)) return value.ToLowerInvariant();
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        if (OperatingSystem.IsMacOS())
        {
            var bytes = new byte[37];
            var size = (nuint)bytes.Length;
            if (sysctlbyname("kern.bootsessionuuid", bytes, ref size, IntPtr.Zero, 0) == 0
                && size is > 0 and <= 37
                && Guid.TryParse(Encoding.ASCII.GetString(bytes, 0, (int)size).TrimEnd('\0'), out var identifier))
                return "macos-" + identifier.ToString("D");
        }

        // Never guess a boot identity from the mutable wall clock. If the OS
        // cannot supply one, only this process can reuse its elapsed counter;
        // reopening falls back to UTC and the protected rollback checkpoint.
        return "process-" + Guid.NewGuid().ToString("D");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BootEnvironment
    {
        public Guid Identifier;
        public uint FirmwareType;
        public ulong Flags;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int QuerySystemInformation(int informationClass, out BootEnvironment information, uint size, out uint returnLength);

    [DllImport("libSystem.dylib", CharSet = CharSet.Ansi)]
    private static extern int sysctlbyname(string name, [Out] byte[] value, ref nuint size, IntPtr newValue, nuint newSize);

    private const int ClockBoottime = 7;

    [StructLayout(LayoutKind.Sequential)]
    private struct Timespec
    {
        public long Seconds;
        public long Nanoseconds;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MachTimebaseInfo
    {
        public uint Numer;
        public uint Denom;
    }

    [DllImport("libc", EntryPoint = "clock_gettime", SetLastError = true)]
    private static extern int clock_gettime(int clockId, out Timespec value);

    [DllImport("libSystem.dylib")]
    private static extern ulong mach_continuous_time();

    [DllImport("libSystem.dylib")]
    private static extern int mach_timebase_info(out MachTimebaseInfo info);
}

public sealed class NightflyerConfig
{
    public required string SystemId { get; init; }
    public string BaseUrl { get; init; } = "https://systemlocker.net";
    public string ExpectedIssuer { get; init; } = "https://systemlocker.net";
    public string SdkVersion { get; init; } = "0.2.0";
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public int IdempotentTransportRetries { get; init; } = 1;
    public TimeSpan InstallationLockTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>
    /// Requires a signed online response before a persisted lease can be used
    /// after the OS boot changes. Enable this stricter policy when its added
    /// snapshot-replay resistance is worth requiring connectivity after reboot.
    /// </summary>
    public bool RequireOnlineAfterReboot { get; init; } = false;
    public INightflyerClock Clock { get; init; } = SystemNightflyerClock.Instance;

    // The key ring is a local trust root. Never populate it from an unsigned response.
    public required IReadOnlyDictionary<string, string> TrustedSigningKeys { get; init; }
}

public sealed record HttpExchange(
    int StatusCode,
    byte[] Body,
    string? TransportError = null,
    IReadOnlyDictionary<string, string>? Headers = null)
{
    public TimeSpan? RetryAfter
    {
        get
        {
            if (Headers is null || !Headers.TryGetValue("Retry-After", out var value)) return null;
            if (int.TryParse(value, out var seconds) && seconds >= 0) return TimeSpan.FromSeconds(seconds);
            if (!DateTimeOffset.TryParse(value, out var date)) return null;
            var remaining = date - DateTimeOffset.UtcNow;
            return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
        }
    }
}

public interface INightflyerTransport
{
    Task<HttpExchange> PostJsonAsync(
        string url,
        string body,
        IReadOnlyDictionary<string, string> headers,
        CancellationToken cancellationToken = default);
}

public sealed class DefaultNightflyerTransport : INightflyerTransport, IDisposable
{
    private const int MaxResponseBytes = 1024 * 1024;
    private readonly HttpClient _http;

    public DefaultNightflyerTransport(TimeSpan timeout, string userAgent)
    {
        _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = timeout };
        _http.DefaultRequestHeaders.UserAgent.Add(ProductInfoHeaderValue.Parse(userAgent));
    }

    public async Task<HttpExchange> PostJsonAsync(
        string url,
        string body,
        IReadOnlyDictionary<string, string> headers,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var content = new StringContent(body, Encoding.UTF8);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var request = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = content,
            };
            foreach (var pair in headers) request.Headers.TryAddWithoutValidation(pair.Key, pair.Value);

            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                return new HttpExchange((int)response.StatusCode, [], "response body exceeds 1 MiB limit");

            var responseBody = await ReadBoundedBodyAsync(response.Content, cancellationToken).ConfigureAwait(false);
            var responseHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pair in response.Headers) responseHeaders[pair.Key] = string.Join(",", pair.Value);
            foreach (var pair in response.Content.Headers) responseHeaders[pair.Key] = string.Join(",", pair.Value);
            return new HttpExchange(
                (int)response.StatusCode,
                responseBody,
                Headers: responseHeaders);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException)
        {
            return new HttpExchange(0, [], exception.Message);
        }
    }

    internal static async Task<byte[]> ReadBoundedBodyAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using var input = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var output = new MemoryStream();
        var buffer = new byte[81920];
        for (;;)
        {
            var count = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (count == 0) break;
            if (count > MaxResponseBytes - output.Length)
                throw new InvalidDataException("response body exceeds 1 MiB limit");
            await output.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
        }
        return output.ToArray();
    }

    public void Dispose() => _http.Dispose();
}

public interface IInstallationKey
{
    string PublicJwk { get; }
    string Thumbprint { get; }
    byte[] Sign(ReadOnlySpan<byte> input);
}

public sealed record InstallationKeyHandle(string Reference, IInstallationKey Key);

/// <summary>Loads or creates a persistent, preferably non-exportable P-256 installation key.</summary>
public interface INightflyerInstallationKeyProvider
{
    InstallationKeyHandle Create(string systemId);
    InstallationKeyHandle Load(string systemId, string reference);
    void Delete(string systemId, string reference);
}

/// <summary>Windows CNG installation keys. The platform crypto provider is preferred, with the software KSP as a fallback.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCngInstallationKeyProvider : INightflyerInstallationKeyProvider
{
    private const string ReferencePrefix = "cng-v1:";

    public InstallationKeyHandle Create(string systemId)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows CNG installation keys are available only on Windows.");

        var name = $"SystemLocker.Nightflyer.{systemId}.{Guid.NewGuid():N}";
        CngKey key;
        var provider = CngProvider.MicrosoftPlatformCryptoProvider;
        try
        {
            key = CreateKey(name, provider);
        }
        catch (CryptographicException)
        {
            provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
            key = CreateKey(name, provider);
        }

        var referencePayload = JsonSerializer.SerializeToUtf8Bytes(new CngReference(provider.Provider, name));
        var reference = ReferencePrefix + Base64Url.Encode(referencePayload);
        return new InstallationKeyHandle(reference, new EcdsaInstallationKey(new ECDsaCng(key)));
    }

    /// <summary>Opens or creates the stable installation key used by memory-only sessions on this Windows user profile.</summary>
    public InstallationKeyHandle OpenOrCreateStable(string systemId)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows CNG installation keys are available only on Windows.");
        var name = $"SystemLocker.Nightflyer.{systemId}.memory";
        var providers = new[] { CngProvider.MicrosoftPlatformCryptoProvider, CngProvider.MicrosoftSoftwareKeyStorageProvider };

        foreach (var provider in providers)
        {
            try
            {
                var existing = CngKey.Open(name, provider, CngKeyOpenOptions.UserKey);
                return Handle(existing, provider, name);
            }
            catch (CryptographicException) { }
        }

        foreach (var provider in providers)
        {
            try { return Handle(CreateKey(name, provider), provider, name); }
            catch (CryptographicException)
            {
                // Another process may have won the named-key creation race.
                try { return Handle(CngKey.Open(name, provider, CngKeyOpenOptions.UserKey), provider, name); }
                catch (CryptographicException) { }
            }
        }
        throw new NightflyerException(NightflyerFailure.LocalFailure, "Windows could not open or create the Nightflyer installation key.");
    }

    public InstallationKeyHandle Load(string systemId, string reference)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows CNG installation keys are available only on Windows.");
        if (!reference.StartsWith(ReferencePrefix, StringComparison.Ordinal))
            throw new NightflyerException(NightflyerFailure.InvalidState, "The persistent installation-key reference is invalid.");

        try
        {
            var payload = JsonSerializer.Deserialize<CngReference>(Base64Url.Decode(reference[ReferencePrefix.Length..]))
                ?? throw new JsonException();
            if (!payload.Name.StartsWith($"SystemLocker.Nightflyer.{systemId}.", StringComparison.Ordinal))
                throw new NightflyerException(NightflyerFailure.InvalidState, "The persistent installation key belongs to another system.");
            var provider = new CngProvider(payload.Provider);
            var key = CngKey.Open(payload.Name, provider, CngKeyOpenOptions.UserKey);
            return new InstallationKeyHandle(reference, new EcdsaInstallationKey(new ECDsaCng(key)));
        }
        catch (NightflyerException) { throw; }
        catch (Exception exception) when (exception is CryptographicException or JsonException or ArgumentException)
        {
            throw new NightflyerException(NightflyerFailure.InvalidState, "The persistent installation key is unavailable.");
        }
    }

    public void Delete(string systemId, string reference)
    {
        if (!reference.StartsWith(ReferencePrefix, StringComparison.Ordinal))
            throw new NightflyerException(NightflyerFailure.InvalidState, "The persistent installation-key reference is invalid.");
        try
        {
            var payload = JsonSerializer.Deserialize<CngReference>(Base64Url.Decode(reference[ReferencePrefix.Length..]))
                ?? throw new JsonException();
            if (!payload.Name.StartsWith($"SystemLocker.Nightflyer.{systemId}.", StringComparison.Ordinal))
                throw new NightflyerException(NightflyerFailure.InvalidState, "The persistent installation key belongs to another system.");
            using var key = CngKey.Open(payload.Name, new CngProvider(payload.Provider), CngKeyOpenOptions.UserKey);
            key.Delete();
        }
        catch (NightflyerException) { throw; }
        catch (Exception exception) when (exception is CryptographicException or JsonException or ArgumentException)
        {
            throw new NightflyerException(NightflyerFailure.LocalFailure, "The persistent installation key could not be deleted.");
        }
    }

    private static CngKey CreateKey(string name, CngProvider provider)
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = provider,
            KeyCreationOptions = CngKeyCreationOptions.None,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
        };
        return CngKey.Create(CngAlgorithm.ECDsaP256, name, parameters);
    }

    private static InstallationKeyHandle Handle(CngKey key, CngProvider provider, string name)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new CngReference(provider.Provider, name));
        return new InstallationKeyHandle(ReferencePrefix + Base64Url.Encode(payload), new EcdsaInstallationKey(new ECDsaCng(key)));
    }

    private sealed record CngReference(string Provider, string Name);
}

/// <summary>In-memory P-256 installation proof key.</summary>
public sealed class EcdsaInstallationKey : IInstallationKey, IDisposable
{
    private readonly ECDsa _key;
    private readonly string _jwk;

    public EcdsaInstallationKey(ECDsa? key = null)
    {
        _key = key ?? ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = _key.ExportParameters(false);
        if (parameters.Q.X is not { Length: 32 } x || parameters.Q.Y is not { Length: 32 } y)
        {
            _key.Dispose();
            throw new NightflyerException(NightflyerFailure.Configuration, "Installation key must use the P-256 curve.");
        }

        _jwk = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{Base64Url.Encode(x)}\",\"y\":\"{Base64Url.Encode(y)}\"}}";
        Thumbprint = Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(_jwk)));
    }

    public string PublicJwk => _jwk;
    public string Thumbprint { get; }
    public byte[] Sign(ReadOnlySpan<byte> input) => _key.SignData(input, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    public byte[] ExportPkcs8() => _key.ExportPkcs8PrivateKey();

    public static EcdsaInstallationKey ImportPkcs8(ReadOnlySpan<byte> bytes)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(bytes, out var read);
            if (read != bytes.Length) throw new CryptographicException("Trailing key data.");
            return new EcdsaInstallationKey(key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public void Dispose() => _key.Dispose();
}

internal static partial class ProtocolValidation
{
    [GeneratedRegex("\\A[0-9A-HJKMNP-TV-Z]{26}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex KidPattern();

    [GeneratedRegex("\\A[A-Za-z0-9]{20}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SystemPattern();

    [GeneratedRegex("\\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex UuidV4Pattern();

    public static bool IsKid(string value) => KidPattern().IsMatch(value);
    public static bool IsSystemId(string value) => SystemPattern().IsMatch(value);
    public static bool IsUuidV4(string value) => UuidV4Pattern().IsMatch(value);

    public static Uri RequireHttpsOrigin(string value, string name)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || string.IsNullOrEmpty(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment)
            || uri.AbsolutePath is not "/")
        {
            throw new NightflyerException(NightflyerFailure.Configuration, $"{name} must be an HTTPS origin without a path, query, fragment, or credentials.");
        }
        return uri;
    }

    public static void RequireValidUnicode(string value)
    {
        var span = value.AsSpan();
        while (!span.IsEmpty)
        {
            var status = Rune.DecodeFromUtf16(span, out _, out var consumed);
            if (status != OperationStatus.Done)
                throw new NightflyerException(NightflyerFailure.Configuration, "Request strings must contain valid Unicode scalar values.");
            span = span[consumed..];
        }
    }
}

internal static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string value, int? expectedBytes = null)
    {
        if (string.IsNullOrEmpty(value) || value.Contains('=') || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
            throw new NightflyerException(NightflyerFailure.InvalidToken, "Invalid base64url encoding.");
        var padded = value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4);
        byte[] bytes;
        try { bytes = Convert.FromBase64String(padded); }
        catch (FormatException) { throw new NightflyerException(NightflyerFailure.InvalidToken, "Invalid base64url encoding."); }
        if (expectedBytes is not null && bytes.Length != expectedBytes)
            throw new NightflyerException(NightflyerFailure.InvalidToken, "Unexpected base64url length.");
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(value), Encoding.ASCII.GetBytes(Encode(bytes))))
            throw new NightflyerException(NightflyerFailure.InvalidToken, "Non-canonical base64url encoding.");
        return bytes;
    }
}
