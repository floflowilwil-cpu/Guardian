namespace Guardian.Contracts.Updates;

public enum UpdateDownloadJobState
{
    Queued,
    Downloading,
    Completed,
    Failed
}

public sealed record UpdateDownloadJobDto(
    Guid JobId,
    UpdateDownloadJobState State,
    UpdateStagedPackageDto? Package,
    string? Error,
    DateTimeOffset UpdatedAtUtc);
