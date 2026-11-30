<a id="readme-top"></a>

<div align="center">

<img src="assets/logo.png" alt="Logo exPORTyaks" width="120">

# exPORTyaks

Layanan inti penjelajah destinasi wisata: destinasi, cerita budaya, dan ulasan.

Tugas Besar II3160 Teknologi Sistem Terintegrasi × II3140 Pengembangan Web dan Aplikasi Mobile, konteks **Tourism**

[![ci](https://github.com/ZulfaNurhuda/exPORTyaks/actions/workflows/ci.yml/badge.svg)](https://github.com/ZulfaNurhuda/exPORTyaks/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=flat-square&logo=go&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-modernc-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-3-6BA539?style=flat-square&logo=openapiinitiative&logoColor=white)
[![Conventional Commits](https://img.shields.io/badge/Conventional_Commits-1.0.0-FE5196?style=flat-square&logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org/en/v1.0.0/)

[📖 Tentang](#-tentang) · [🧭 Arsitektur](#-arsitektur) · [🚀 Memulai](#-memulai) · [🔧 Konfigurasi](#-konfigurasi) · [🔌 API](#-api) · [🧪 Pengujian](#-pengujian) · [🚢 Deploy](#-deploy)

</div>

---

## 📖 Tentang

exPORTyaks menyimpan akun, destinasi, cerita budaya, ulasan, dan hasil kuis untuk konteks Tourism. Data destinasi diisi dari data awal dan dibuka untuk konteks lain lewat API.

- Daftar, pencarian, dan filter destinasi berdasarkan kategori, wilayah, atau jarak
- Cerita budaya per destinasi
- Ulasan dan rating
- Riwayat hasil kuis destinasi
- Autentikasi JWT, *refresh token*, *token exchange*, dan API key klien

---

## 🧭 Arsitektur

```mermaid
flowchart LR
    subgraph Health
        A1[Selaras<br/>app] --> I1[Selaras<br/>IL] --> C1[(selaREST)]
    end
    subgraph Tourism
        A2[ExploreYuk<br/>app] --> I2[ExploreYuk<br/>IL] --> C2[(exPORTyaks)]
    end
    subgraph Education
        A3[Kriwils<br/>app] --> I3[Kriwils<br/>IL] --> C3[(kriWHEELS)]
    end
    I1 -.-> C2 & C3
    I2 -.-> C1 & C3
    I3 -.-> C1 & C2
    classDef here stroke-width:4px
    class C2 here
```

Garis penuh adalah jalur milik konteks sendiri, garis putus-putus adalah integrasi lintas konteks. Aplikasi hanya memanggil *integration layer* (IL) miliknya, dan tiap layanan inti memiliki datanya sendiri.

### 🌳 Struktur Repositori

```
.
├── .github/
│   └── workflows/    CI GitHub Actions
├── api/
│   └── openapi/      kontrak API (exportyaks.yaml)
├── cmd/
│   └── exportyaks/   entry point: serve, healthcheck, admin
├── internal/
│   ├── app/          perakitan server dan uji alur
│   ├── auth/         akun, token JWT, kunci tanda tangan
│   ├── authapi/      kontrak identitas antar modul
│   ├── config/       konfigurasi dari environment
│   ├── domain/       destinasi, cerita, ulasan, data awal
│   ├── httpx/        format galat dan middleware
│   └── store/        SQLite dan migrasi
├── deploy/
│   └── stb/          compose dan contoh env
├── Dockerfile        image distribusi
└── Taskfile.yml      lint, uji, build
```

---

## 🚀 Memulai

Prasyarat: [Go](https://go.dev/dl/) 1.27 atau lebih baru. Docker bersifat opsional.

### 1. Ambil kode

```bash
git clone https://github.com/ZulfaNurhuda/exPORTyaks.git
cd exPORTyaks
```

### 2. Jalankan

<details open>
<summary><b>🐧 Linux / 🍎 macOS</b> (bash, zsh)</summary>

```bash
export PUBLIC_BASE_URL="http://localhost:8080"
export DB_PATH="data/app.db"
export KEY_ENCRYPTION_SECRET="$(openssl rand -base64 32)"
export PAIRWISE_SECRET="$(openssl rand -base64 32)"
mkdir -p data
go run ./cmd/exportyaks serve
```

</details>

<details>
<summary><b>🪟 Windows</b> (PowerShell 7)</summary>

```powershell
$env:PUBLIC_BASE_URL = "http://localhost:8080"
$env:DB_PATH = "data/app.db"
$env:KEY_ENCRYPTION_SECRET = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:PAIRWISE_SECRET = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
New-Item -ItemType Directory -Force data
go run ./cmd/exportyaks serve
```

</details>

> [!IMPORTANT]
> Perintah di atas membuat rahasia baru setiap kali dijalankan. Simpan nilainya bila basis data akan dipakai ulang.

### 3. Periksa

```bash
curl http://localhost:8080/api/v1/health
```

---

## 🔧 Konfigurasi

Seluruh konfigurasi berasal dari *environment variable*. Daftar lengkap ada di [`deploy/stb/.env.example`](deploy/stb/.env.example).

| Variabel | Keterangan |
|---|---|
| `PUBLIC_BASE_URL` | alamat publik layanan (wajib) |
| `KEY_ENCRYPTION_SECRET`, `PAIRWISE_SECRET` | 32 byte acak dalam base64 (wajib) |
| `TRUSTED_ISSUERS` | penerbit token konteks lain yang dipercaya |
| `EXCHANGE_ALLOW` | pasangan audiens dan *scope* yang boleh ditukar |
| `HTTP_ADDR` | alamat dengar, bawaan `:8080` |
| `DB_PATH` | lokasi berkas SQLite |

---

## 🔌 API

Kontrak lengkap: [`api/openapi/exportyaks.yaml`](api/openapi/exportyaks.yaml). Ringkasan *path*:

| Kelompok | Path |
|---|---|
| Sistem | `/health` `/clients` |
| Autentikasi | `/auth/register` `/auth/login` `/auth/refresh` `/auth/logout` `/auth/token/exchange` `/me` |
| Destinasi | `/destinations` `/destinations/{id}` `/destinations/{id}/stories` `/categories` `/regions` |
| Ulasan dan kuis | `/destinations/{id}/reviews` `/me/reviews` `/quiz-results` |

---

## 🧪 Pengujian

```bash
go test ./...
```

CI menjalankan `task ci` (lint, uji dengan *race detector*, *build*) lalu membangun *image* `linux/arm64`.

---

## 🚢 Deploy

Target deploy adalah STB (`linux/arm64`) di balik *tunnel*. Salin contoh env, isi nilainya, lalu jalankan:

<details open>
<summary><b>🐧 Linux / 🍎 macOS</b> (bash, zsh)</summary>

```bash
cp deploy/stb/.env.example deploy/stb/.env
docker compose -f deploy/stb/compose.yaml up -d --build
```

</details>

<details>
<summary><b>🪟 Windows</b> (PowerShell 7)</summary>

```powershell
Copy-Item deploy/stb/.env.example deploy/stb/.env
docker compose -f deploy/stb/compose.yaml up -d --build
```

</details>

*Port* hanya terikat ke `127.0.0.1` (`HOST_PORT=7081`). Berkas `.env` tidak boleh masuk repositori.

---

## 🔗 Repositori Terkait

| Konteks | Aplikasi + IL | Layanan inti |
|---|---|---|
| Health & Wellbeing | [Selaras](https://github.com/ZulfaNurhuda/Selaras) | [selaREST](https://github.com/ZulfaNurhuda/selaREST) |
| Education | [Kriwils](https://github.com/ZulfaNurhuda/Kriwils) | [kriWHEELS](https://github.com/ZulfaNurhuda/kriWHEELS) |
| Tourism | [ExploreYuk](https://github.com/ZulfaNurhuda/ExploreYuk) | **exPORTyaks** (repo ini) |

---

<div align="center">

[⬆ Kembali ke atas](#readme-top)

</div>
