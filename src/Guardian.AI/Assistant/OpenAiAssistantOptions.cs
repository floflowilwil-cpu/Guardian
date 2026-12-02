namespace Guardian.AI.Assistant;

/// <summary>Configuration de l'assistant conversationnel OpenAI.</summary>
public sealed class OpenAiAssistantOptions
{
    public string ApiKey { get; set; } = string.Empty;
    public string Model { get; set; } = "gpt-6-luna";
    public int MaximumSignals { get; set; } = 20;
}
