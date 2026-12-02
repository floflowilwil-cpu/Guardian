# Guardian.Policy — Moteur de Décisions et Garde-fous (§10)

**Module :** `Guardian.Policy`<br>
**Responsable :** Développeur 3 & Développeur 4 (Florent + John)<br>
**Cible :** .NET 10 (`net10.0`)

Ce module implémente le moteur central de décision `IPolicyEngine` (`GuardianPolicyEngine`), garantissant la séparation stricte entre l'évaluation technique (scanner, heuristiques, IA, comportement) et l'exécution effective d'une action de remédiation par `Guardian.Service`.

---

## 1. Contrats typés (`src/Guardian.Contracts/Policy/`)

- **`PolicyAction`** *(liste blanche stricte, §10.1)* : `Allow`, `Monitor`, `Warn`, `RequireUserConfirmation`, `Block`, `Quarantine`, `TemporaryNetworkBlock`, `Restore`, `RemoveAfterConfirmation` (`Unknown = 0` systématiquement refusé).
- **`AutonomyLevel`** *(§10.2)* :
  - `L0` (*Observation*) : journalisation et alertes uniquement ;
  - `L1` (*Assisté*, défaut) : avertissement ou demande de confirmation humaine explicite ;
  - `L2` (*Semi-autonome*) : quarantaine automatique réversible uniquement pour une menace très fiable (`Verdict == Malicious`, `RiskScore >= 85`, signature ou corroboration indépendante, binaire non signé/système) ;
  - `L3` (*Autonomie bornée*) : `L2` + actions réversibles explicitement listées (`TemporaryNetworkBlock`, `Block`) sous corroboration indépendante.
- **`IPolicyEngine`** :
  - `EvaluateThreat(PolicyEvaluationRequest)` : décide de l'action pour une détection ;
  - `EvaluateAction(PolicyCommandEvaluationRequest)` : valide toute action privilégiée avant exécution ;
  - `GetStatus()` et `ResetCircuitBreaker()` : expose les compteurs, la fenêtre glissante et le disjoncteur.

---

## 2. Garde-fous non contournables (§10.3)

- **Protection des chemins système et Guardian (`ProtectedPathGuard`) :** interdit la quarantaine, le blocage ou la restauration vers les racines de lecteur, `Windows`, `System32`, `Windows Defender`, le répertoire exécutable du service et le dossier de quarantaine.
- **Composants critiques protégés (`POL-CRITICAL-SYSTEM-GUARD`) :** même en `L2`/`L3`, aucune remédiation automatique n'est autorisée sur un composant système critique.
- **Isolation de l'assistant IA (`POL-AI-NO-DIRECT-ACTION`) :** toute demande émanant de l'assistant IA vers une action corrective est ramenée à `RequireUserConfirmation`.
- **Aucune suppression automatique (`POL-NO-AUTO-DELETE`, `POL-ADMIN-REQUIRED`, `POL-CONFIRMATION-REQUIRED`) :** `Restore` et `RemoveAfterConfirmation` exigent des privilèges administrateur par défaut (`RequireAdminForRestoreAndDelete = true`) et une confirmation humaine explicite.
- **Limite de fréquence et disjoncteur anti-boucle (`POL-RATE-LIMIT`, `POL-CIRCUIT-BREAKER`) :** fenêtre glissante configurable (`PolicyMaxActionsPerMinute = 10`, `PolicyCircuitBreakerThreshold = 15` sur `60 s`).

---

## 3. Intégration dans `Guardian.Service`

- `GuardianServiceRegistrationExtensions.AddGuardianServiceCore` enregistre `IPolicyEngine` (`GuardianPolicyEngine`) avec les options `PolicyAutonomyLevel`, `PolicyMaxActionsPerMinute`, `PolicyCircuitBreakerThreshold` et le répertoire de quarantaine dans `AdditionalProtectedDirectories`.
- `IpcRequestDispatcher` valide les actions IPC (`QuarantineFile`, `RestoreQuarantineItem`, `DeleteQuarantineItem`) via `IPolicyEngine.EvaluateAction(...)` et expose `IpcCommandType.GetPolicyStatus (22)` / `NamedPipeIpcClient.GetPolicyStatusAsync()`.
- `ScanExecutionCoordinator` évalue chaque détection persistée via `IPolicyEngine.EvaluateThreat(...)` et attache la preuve `Kind = "Policy"` dans `ThreatRecordDto`.
