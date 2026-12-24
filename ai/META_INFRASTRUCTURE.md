# Politica operativa di esempio

VERSION=71
STATUS=SOLE_CROSS_PROJECT_AUTHORITY

Questo modello riguarda solo l'ambiente dimostrativo. La configurazione e le autorizzazioni della propria installazione restano private.

## I nove principi MV2.0, aggiornati per MV2.2

1. **Richiesta naturale.** Concordare l'obiettivo con il proprietario.
2. **Un risultato, minimo lavoro.** Limitare le modifiche a quelle utili.
3. **Nessun coordinamento manuale.** Rendere ripetibili gli interventi.
4. **Dati, privacy e consenso.** Proteggere dati e credenziali prima del trasferimento.
5. **Stato reale, non dichiarazioni.** Verificare con una lettura indipendente.
6. **Concorrenza Git sicura.** Separare i worktree e rispettare il writer del progetto.
7. **Validazione proporzionata.** Provare i dati sintetici prima dei dati operativi.
8. **Specialisti quando servono.** Rispettare i confini dei singoli progetti.
9. **Lo storico informa, non comanda.** Richiedere una decisione attuale per ogni concessione.

## Protocol resolution

Verificare origine, revisione e sezioni richieste. Se manca un'origine attendibile, fermare le operazioni che richiedono un criterio remoto.

## Cross-project repository scope

scope_preflight=megavault.py_project-scope

Controllare progetto, manutenzione, identità e autorizzazione.

## Git single writer and durable tasks

Usare un solo writer, con esclusione reciproca e verifica della revisione risultante.

## Project NV (cross-project)

Aggiornare la versione solo se il progetto lo richiede.

## Python

Per le verifiche isolate usare la libreria standard quando sufficiente. Non eseguire script di un checkout sconosciuto con accesso ai dati privati.

## Sicurezza tecnica e affidabilità

Consultare [la procedura per i dati privati](PRIVATE_STORAGE.md). Conservare fuori da Git i dati operativi, gli archivi e le copie di recupero.

## Stop conditions

Fermarsi su identità dubbie, sorgenti non verificate, dati inattesi o conflitti con altri writer.

retired_orchestrators=C2|C3
