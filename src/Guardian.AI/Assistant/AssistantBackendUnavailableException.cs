namespace Guardian.AI.Assistant;

/// <summary>Indique qu'aucun modèle conversationnel utilisable ne répond à la configuration locale.</summary>
public sealed class AssistantBackendUnavailableException : Exception
{
    public AssistantBackendUnavailableException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
