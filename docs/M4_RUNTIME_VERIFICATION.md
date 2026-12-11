# Astakos Follow-up Bridge · επαλήθευση M4

**11 Δεκεμβρίου 2026** · Τοπικό `main`, βάση `d783980`, schema Bridge v5. Το M4 παραδίδεται για ανεξάρτητο review πριν από commit και την έγκριση εγκατάστασης.

## Αποτελέσματα

| Περιβάλλον | Baseline | Πλήρης σουίτα M4 |
|---|---:|---:|
| System Python 3.14.10 | 80 πέρασαν · 15,421 s | 100 πέρασαν, 2 tests του Hermes παραλείφθηκαν · 14,702 s |
| Ενεργό Hermes venv Python 3.14.9 | 80 πέρασαν · 10,211 s | 102 πέρασαν · 17,782 s |

Η δεύτερη εκτέλεση κάλυψε και τα δύο tests που χρειάζονται το εγκατεστημένο Hermes. Χρησιμοποίησε προσωρινό προφίλ, συνθετική Astakos SQLite, απομονωμένο cron store και mock στη διεπαφή του μοντέλου. Το `git diff --check` πέρασε. Ο έλεγχος των 20 αρχείων υλοποίησης, ρυθμίσεων, tests και τεκμηρίωσης δεν βρήκε αντιστοιχίες για γνωστές μορφές credentials ή πραγματικό recipient στη ρύθμιση. Το offline wheel build ολοκληρώθηκε και τα 13 modules του wheel ταυτίστηκαν byte προς byte με τον πηγαίο κώδικα του working tree.

## Συμβατότητα με το εγκατεστημένο Hermes

- Το ενεργό περιβάλλον εντοπίστηκε από τη διεργασία gateway. Το εγκατεστημένο πακέτο Windows ήταν Hermes Agent `2026.8192.2543.0`.
- Η πραγματική ανακάλυψη plugins φόρτωσε το manifest. Το runtime registry εκτέλεσε το `bridge_view` με δεσμευμένο Telegram DM context και το gateway dispatcher εκτέλεσε το `/bridge status`.
- Το πραγματικό `cron.jobs.create_job` δημιούργησε σε προσωρινό store ένα paused, local-only, script-only job. Ο scheduler εκτέλεσε το απομονωμένο `bridge-tick.py` με αποτέλεσμα shadow και `wakeAgent: false`. Ο native runner το αντιμετώπισε ως σιωπηλή εκτέλεση.
- Στο εγκατεστημένο `cron.monitor.check_monitor` το SHA-256 αποθηκεύεται πριν από την εκτέλεση του agent. Ο κανονικός cron agent ανοίγει τη μνήμη του προφίλ, και το cron API δεν συνδυάζει `monitor_script` με `no_agent`. Το M4 χρησιμοποιεί το script-only job του Hermes, σταθερό σήμα wake και δικό του durable acknowledgement στο Bridge SQLite. Το catalog blueprint API δεν αποτυπώνει τα πεδία `script`, `no_agent`, `paused`, οπότε το paused job ορίζεται με το πραγματικό `create_job`.
- Επιβεβαιώθηκε το interface του `PluginLlm.complete` με mock στο host inference. Η κλήση δεν ορίζει provider, model ή tools. Η πραγματική δρομολόγηση στον ενεργό provider παραμένει προς δοκιμή στην εγκεκριμένη φάση shadow.
- Επιθεωρήθηκαν το `hermes send --json`, οι τοπικές λωρίδες success/failure και η ουρά παράδοσης του scheduler. Δεν εκτελέστηκε αποστολή. Η εγκατεστημένη διαμόρφωση είχε ως memory provider το Astakos Memory v0.2.0-beta.4. Το Autonomous v0.7.2 είχε ενεργό job `1f112b00c858` ανά 15 λεπτά και χρησιμοποιεί cooldown 90 λεπτών.

## Έλεγχοι συμπεριφοράς

- Επαληθεύτηκε μέσα από το cron wake η μεταφορά υπενθύμισης από **09:30 σε 11:00** όταν η δομημένη ώρα του ραντεβού αλλάζει από 10:00 σε 11:30, πριν από αξιολόγηση με μοντέλο.
- Ελέγχθηκαν provider timeout, malformed JSON, αστοχία κατά την προετοιμασία, διακοπή μετά το claim, restart, ταυτόχρονα claims και ωρίμανση backoff στα 5, 15 και 60 λεπτά. Το ίδιο pending generation δίνει σταθερό stdout.
- Ελέγχθηκε η απόρριψη άσχετου fact του ίδιου owner από τον read-only client σε cron context, καθώς και η απόρριψη ξένου profile, ξένου owner, group και ασύμφωνου session key. Οι μόνοι cron συσχετισμοί προέρχονται από enrolled bindings, ρητές εξαρτήσεις και επαληθευμένους απογόνους lineage.
- Ελέγχθηκε `FORGET` όσο εκκρεμεί το μοντέλο. Η απόφαση απορρίφθηκε ως stale. Τα mock transports κατέγραψαν μηδέν κλήσεις. Η shadow ανασκόπηση και το χειροκίνητο shadow κλείσιμο αβέβαιης περίπτωσης δεν έγραψαν αποδείξεις παράδοσης, δεν αύξησαν `sends_count` και δεν ενεργοποίησαν cooldown.

## Εκκρεμότητες πριν από ενεργοποίηση

- Εκκρεμεί ανεξάρτητο review. Τα αρχεία βρίσκονται στο τοπικό working tree. Δεν έγιναν commit, push, release, αλλαγή live config, εγκατάσταση ή ενεργοποίηση cron στο ενεργό Hermes.
- Το ελεγμένο κανάλι είναι Telegram DM. WhatsApp και routed profiles με διαφορετικό subprocess home χρειάζονται ξεχωριστή επαλήθευση. Στον system Python χωρίς tzdata, οι ημερομηνίες των εργαλείων χρειάζονται ρητό UTC offset.
- Η διατύπωση της προεπισκόπησης είναι ντετερμινιστική από τα templates του M3. Το μοντέλο δίνει δομημένη απόφαση και προαιρετικό τύπο πρότασης. Ένα παλιό dispatched reservation μένει σε αναμονή εγκεκριμένης ανάκτησης, ώστε το shadow να μην γράψει πραγματικό cooldown.
- Η ανάγνωση του cooldown του Autonomous είναι συμβουλευτική. Πριν από μελλοντική πραγματική παράδοση απαιτείται απόφαση για έναν ενεργό αποστολέα ή κοινό ατομικό συντονισμό.

Στο repository βρίσκονται το `docs/M4_ROLLOUT.md` με τη διαδικασία εγκατάστασης και rollback, το `integration/hermes/config.example.yaml` και το `docs/M4_INTEGRATION_CONTRACT.md`.
