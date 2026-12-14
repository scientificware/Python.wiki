# Partie 1 : Synthèse Complète — Observabilité, Python & Cybersécurité

### 1. Concepts clés : De l'anomalie métrique à la cybersécurité
* **Anomalie métrique :** Écart statistiquement inhabituel dans les données de performance d'un serveur (pic CPU, fuite de RAM, hausse du trafic réseau, latence disque). Elle permet d'anticiper une panne ou de repérer une intrusion.
* **L'articulation Observabilité / SIEM lors d'une attaque :**
  1. **Détection (Observabilité) :** Un outil ou script repère un pic CPU anormal en pleine nuit.
  2. **Corrélation (SIEM) :** L'alerte technique est croisée avec les journaux de sécurité de l'**EDR/XDR** (ex. : connexion SSH suspecte au même instant).
  3. **Réaction (SOAR & SOC) :** Le **SOAR** bloque automatiquement l'IP malveillante pendant que les analystes du **SOC** (comme ceux de Sigma) isolent la machine.

### 2. Glossaire des sigles

| Sigle | Signification | Rôle clé |
| :--- | :--- | :--- |
| **CPU / RAM** | Processeur / Mémoire vive | Ressources matérielles principales surveillées sur un serveur. |
| **I/O** | *Input / Output* | Opérations de lecture et d'écriture sur les disques durs. |
| **DDoS** | *Distributed Denial of Service* | Attaque visant à saturer un serveur par un trafic réseau massif. |
| **SOC** | *Security Operations Center* | Équipe humaine d'experts surveillant le système d'information 24h/24 et 7j/7. |
| **EDR / XDR** | *Endpoint / Extended Detection & Response* | Capteurs sur les machines (EDR) et sur tout le réseau/cloud (XDR) pour bloquer les menaces. |
| **SIEM** | *Security Information & Event Management* | Tour de contrôle (ex. : *Microsoft Sentinel*, *IBM QRadar*) centralisant les journaux (*logs*). |
| **SOAR** | *Security Orchestration, Automation & Response* | Moteur d'automatisation exécutant des réponses immédiates face aux menaces. |
| **NIS2 / DORA** | Directives européennes (2024-2025) | Réglementations imposant une gestion stricte des risques cyber et des notifications rapides d'incidents. |

### 3. Les outils de surveillance et de sécurité

* **Observabilité Open Source :** **Netdata** (IA native immédiate), **Prometheus + Grafana** (standard professionnel de collecte et visualisation), **Zabbix** (surveillance historique complète).
* **Observabilité SaaS / Cloud :** **Datadog**, **New Relic**, **PRTG**, **AWS CloudWatch** (solutions clés en main avec IA prédictive).
* **Cybersécurité (Références du marché) :** **Microsoft Defender / Sentinel** et **IBM QRadar** (déployés par des spécialistes comme Sigma).

### 4. La place de Python
1. **Analyse et IA :** Modélisation de la normale et détection d'anomalies via `NumPy` (Z-score), `Scikit-learn` (*Isolation Forest*) ou `Prophet`.
2. **Collecte sur mesure :** Exposition de métriques vers Prometheus (`prometheus_client` en mode *Pull*) ou envoi vers Datadog (`datadog` en mode *Push*).
3. **Automatisation et Alerte (SOAR) :** Envoi de notifications structurées via `requests` (Webhooks) et exécution de scripts de remédiation.

### 5. Mémo des extraits de code Python

* **Détection statistique (Z-score) :**
```python
import numpy as np

data = [20, 22, 21, 95, 20]
z_scores = np.abs((data - np.mean(data)) / np.std(data))
anomalies = [val for val, z in zip(data, z_scores) if z > 3]
```

* **Détection par Machine Learning (`IsolationForest`) :**
```python
import numpy as np
from sklearn.ensemble import IsolationForest

latence = np.array([[45], [48], [320], [49]])
predictions = IsolationForest(contamination=0.2).fit_predict(latence)  # -1 = Anomalie
```

* **Exposition vers Prometheus (Pull) et Datadog (Push) :**
```python
# Prometheus (Pull)
from prometheus_client import Gauge, start_http_server

start_http_server(8000)
Gauge('serveur_temp', 'Température').set(42.5)

# Datadog (Push)
from datadog import initialize, statsd

initialize(statsd_host='127.0.0.1', statsd_port=8125)
statsd.gauge('serveur.temp', 42.5)
```

---

# Partie 2 : Script Python complet (Détection & Alerte Webhook)

Ce programme complet surveille l'historique CPU, détecte un pic anormal via le Z-score et transmet automatiquement une alerte JSON vers l'URL d'un SIEM ou d'un canal Slack/Teams.

*(Prérequis : `pip install numpy requests`)*

```python
from datetime import datetime
import numpy as np
import requests

# URL du Webhook (remplacer par l'adresse de votre SIEM, Slack ou Teams)
WEBHOOK_URL = 'https://exemple-siem-ou-slack.com/api/webhook'


def envoyer_alerte(serveur, valeur_cpu, moyenne):
  """Envoie une alerte structurée au format JSON vers le SIEM ou la messagerie."""
  payload = {
      'timestamp': datetime.now().isoformat(),
      'severite': 'CRITIQUE',
      'serveur': serveur,
      'message': (
          f'🚨 Anomalie CPU détectée : {valeur_cpu}% (Normale :'
          f' {moyenne:.1f}%)'
      ),
      'action_requise': 'Vérifier les processus actifs et les journaux SSH',
  }

  try:
    # Envoi de la requête HTTP POST
    reponse = requests.post(WEBHOOK_URL, json=payload, timeout=5)
    if reponse.status_code == 200:
      print('✅ Alerte transmise au SIEM / SOC avec succès.')
    else:
      print(f'⚠️ Échec de l’envoi (Code HTTP {reponse.status_code})')
  except requests.exceptions.RequestException as e:
    print(f'❌ Erreur de connexion au Webhook : {e}')


# --- PROGRAMME PRINCIPAL ---
nom_serveur = 'SRV-PROD-PARIS-01'
historique_cpu = [18, 20, 19, 21, 18, 22, 19, 20, 96]  # 96% est le pic anormal

# Calcul de la ligne de base sur les valeurs précédentes
normale = historique_cpu[:-1]
moyenne = np.mean(normale)
ecart_type = np.std(normale)

derniere_valeur = historique_cpu[-1]
z_score = abs((derniere_valeur - moyenne) / ecart_type)

if z_score > 3:
  print(f'Anomalie détectée ({derniere_valeur}%). Déclenchement du Webhook...')
  envoyer_alerte(nom_serveur, derniere_valeur, moyenne)
```
