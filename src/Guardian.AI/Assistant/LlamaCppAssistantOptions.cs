namespace Guardian.AI.Assistant;

/// <summary>Configuration du modèle conversationnel servi par llama.cpp.</summary>
public sealed class LlamaCppAssistantOptions
{
    public string BaseUrl { get; set; } = "http://127.0.0.1:8080/v1";
    public string Model { get; set; } = "guardian-assistant";
    public int MaximumSignals { get; set; } = 20;
}
