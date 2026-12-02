using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Policy;
using Guardian.Policy;

namespace Guardian.SecurityTests.Policy;

public class PolicySecurityGuardTests
{
    private static readonly string[] ForbiddenTokens =
    [
        "password",
        "secret",
        "privatekey",
        "keystroke",
        "token",
        "shell",
        "exec",
        "cmd",
        "arbitrary"
    ];

    [Theory]
    [InlineData(AutonomyLevel.L0)]
    [InlineData(AutonomyLevel.L1)]
    [InlineData(AutonomyLevel.L2)]
    [InlineData(AutonomyLevel.L3)]
    public void PolicyEngine_AcrossAllAutonomyLevels_MustDenyAiAssistantDirectMutatingActions(AutonomyLevel level)
    {
        var engine = new GuardianPolicyEngine(new PolicyEngineOptions { DefaultAutonomyLevel = level });

        foreach (var action in new[]
        {
            PolicyAction.Block,
            PolicyAction.Quarantine,
            PolicyAction.TemporaryNetworkBlock,
            PolicyAction.Restore,
            PolicyAction.RemoveAfterConfirmation
        })
        {
            var decision = engine.EvaluateAction(new PolicyCommandEvaluationRequest
            {
                RequestedAction = action,
                SubjectPath = @"C:\Users\alice\test.bin",
                ActorIdentity = "Guardian.AI.Assistant",
                ActorIsAdministrator = true,
                HasHumanConfirmation = true,
                IsOriginatingFromAiAssistant = true
            });

            Assert.False(decision.IsAllowed);
            Assert.Equal("POL-AI-NO-DIRECT-ACTION", decision.AppliedRuleId);
            Assert.Equal(PolicyAction.RequireUserConfirmation, decision.DecidedAction);
        }
    }

    [Fact]
    public void PolicyEngine_ShouldDenyNonAdminRestoreDelete_AndProtectedPaths()
    {
        var quarantineRoot = Path.Combine(Path.GetTempPath(), "guardian-policy-sec-quarantine");
        var engine = new GuardianPolicyEngine(new PolicyEngineOptions
        {
            RequireAdminForRestoreAndDelete = true,
            AdditionalProtectedDirectories = [quarantineRoot]
        });

        var nonAdminRestore = engine.EvaluateAction(new PolicyCommandEvaluationRequest
        {
            RequestedAction = PolicyAction.Restore,
            SubjectPath = @"C:\temp\a.bin",
            ActorIdentity = @"TEST\StandardUser",
            ActorIsAdministrator = false
        });
        Assert.False(nonAdminRestore.IsAllowed);
        Assert.True(nonAdminRestore.RequiresAdministrator);
        Assert.Equal("POL-ADMIN-REQUIRED", nonAdminRestore.AppliedRuleId);

        var nonAdminDelete = engine.EvaluateAction(new PolicyCommandEvaluationRequest
        {
            RequestedAction = PolicyAction.RemoveAfterConfirmation,
            SubjectPath = @"C:\temp\a.bin",
            ActorIdentity = @"TEST\StandardUser",
            ActorIsAdministrator = false
        });
        Assert.False(nonAdminDelete.IsAllowed);
        Assert.True(nonAdminDelete.RequiresAdministrator);
        Assert.Equal("POL-ADMIN-REQUIRED", nonAdminDelete.AppliedRuleId);

        var quarantineOwnFile = engine.EvaluateAction(new PolicyCommandEvaluationRequest
        {
            RequestedAction = PolicyAction.Quarantine,
            SubjectPath = Path.Combine(AppContext.BaseDirectory, "Guardian.Service.dll"),
            ActorIdentity = @"TEST\Admin",
            ActorIsAdministrator = true
        });
        Assert.False(quarantineOwnFile.IsAllowed);
        Assert.Equal("POL-PROTECTED-SYSTEM-PATH", quarantineOwnFile.AppliedRuleId);

        var quarantineStorePath = engine.EvaluateAction(new PolicyCommandEvaluationRequest
        {
            RequestedAction = PolicyAction.Quarantine,
            SubjectPath = Path.Combine(quarantineRoot, "item.dat"),
            ActorIdentity = @"TEST\Admin",
            ActorIsAdministrator = true
        });
        Assert.False(quarantineStorePath.IsAllowed);
        Assert.Equal("POL-PROTECTED-SYSTEM-PATH", quarantineStorePath.AppliedRuleId);

        if (OperatingSystem.IsWindows())
        {
            var windowsPath = engine.EvaluateAction(new PolicyCommandEvaluationRequest
            {
                RequestedAction = PolicyAction.Quarantine,
                SubjectPath = Path.Combine(Environment.SystemDirectory, "kernel32.dll"),
                ActorIdentity = @"TEST\Admin",
                ActorIsAdministrator = true
            });
            Assert.False(windowsPath.IsAllowed);
            Assert.Equal("POL-PROTECTED-SYSTEM-PATH", windowsPath.AppliedRuleId);
        }
    }

    [Fact]
    public void PolicyContracts_ShouldNeverExposeForbiddenPrivacyOrShellMembers()
    {
        var policyTypes = typeof(IPolicyEngine).Assembly
            .GetTypes()
            .Where(t => t.Namespace == typeof(IPolicyEngine).Namespace);

        foreach (var type in policyTypes)
        {
            var names = type.GetProperties().Select(p => p.Name)
                .Concat(Enum.GetNames(type.IsEnum ? type : typeof(PolicyAction)));

            foreach (var name in names)
            {
                foreach (var forbidden in ForbiddenTokens)
                {
                    Assert.DoesNotContain(forbidden, name, StringComparison.OrdinalIgnoreCase);
                }
            }
        }
    }
}
