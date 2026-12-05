# residence

Wizualizacja 3D zabudowy millwork całej rezydencji (11 pomieszczeń) z wymiarami, detalami i panelem montażu (statusy, notatki, zdjęcia – baza Supabase, projekt `residence`).

Strona jest zaszyfrowana hasłem (AES-GCM, PBKDF2 600k).

## Panel wejść
`/panel/` – lista wejść (data, godzina, czas aktywny i czas sesji, IP, urządzenie, oglądane pomieszczenia, nieudane próby hasła). Hasło panelu sprawdza baza (funkcja `visits_admin`). Jednorazowo trzeba uruchomić `visits.sql` w Supabase → SQL Editor.
