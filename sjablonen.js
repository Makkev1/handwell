// Invulhulp per rubriek. Elk veld: [label, voorbeeld, hint waar je het vindt (mag leeg)].
// Zet hier liever waar iets staat dan geheime codes zelf; de ontvanger ziet alles wat je invult.
const SJABLONEN = {
  "Eerste stappen": [
    {naam:"Mensen inlichten", taak:true, velden:[["Wie als eerste", "Namen en telefoonnummers"], ["Wie mag het verder vertellen", "Bijvoorbeeld: mijn zus regelt de rest van de familie"]]},
    {naam:"Werkgever of uitkering melden", taak:true, velden:[["Bij wie", "Naam bedrijf of instantie, en contactpersoon"], ["Telefoon of e-mail", ""]]},
    {naam:"Uitvaart regelen", taak:true, velden:[["Uitvaartverzekering", "Verzekeraar en polisnummer", "Staat op het polisblad of in de app van de verzekeraar"], ["Waar staan mijn wensen", "Bijvoorbeeld: in de rubriek Wensen"]]},
    {naam:"Notaris inschakelen", taak:true, velden:[["Notaris", "Naam en plaats"], ["Is er een testament", "Ja of nee, en waar het ligt", "Een notaris kan in het Centraal Testamentenregister kijken"]]},
    {naam:"Iets anders regelen", taak:true, velden:[["Wat moet er gebeuren", ""], ["Wie kan helpen", ""]]},
  ],
  "Geld en bank": [
    {naam:"Betaalrekening", velden:[["Bank", "Bijvoorbeeld: ING, Rabobank, ABN AMRO"], ["Rekeningnummer (IBAN)", "NL00 BANK 0000 0000 00", "Staat op je bankpas en bovenaan in je bankapp"], ["Op wiens naam", "Alleen ik, of samen met ..."], ["Wat moet ermee gebeuren", "Bijvoorbeeld: open laten tot de vaste lasten geregeld zijn"]]},
    {naam:"Spaarrekening", velden:[["Bank", ""], ["Rekeningnummer", "", "Staat in je bankapp bij Sparen"], ["Ongeveer bedrag (mag leeg)", "Hoeft niet precies"]]},
    {naam:"Beleggingen", velden:[["Bij welke partij", "Bijvoorbeeld: DEGIRO, Meesman, je bank"], ["Klant- of rekeningnummer", "", "Staat op het jaaroverzicht of in de app"], ["Waar staan de overzichten", "Bijvoorbeeld: in de mail of in de app"]]},
    {naam:"Lening of schuld", velden:[["Bij wie", ""], ["Waarvoor", "Bijvoorbeeld: auto, studie"], ["Contractnummer", "", "Staat op het contract of de maandelijkse afschrijving"]]},
    {naam:"Geld bij iemand tegoed", velden:[["Wie", ""], ["Hoeveel en waarvoor", ""], ["Is het op papier gezet", "Ja of nee, en waar"]]},
    {naam:"Kluis of contant geld", velden:[["Waar", ""], ["Waar ligt de sleutel of code", ""]]},
  ],
  "Verzekeringen en pensioen": [
    {naam:"Verzekering", velden:[["Soort", "Bijvoorbeeld: zorg, woon, inboedel, auto, reis"], ["Verzekeraar", ""], ["Polisnummer", "", "Staat op het polisblad of in de app van de verzekeraar"], ["Wat moet ermee gebeuren", "Bijvoorbeeld: opzeggen, of overzetten op naam van ..."]]},
    {naam:"Overlijdensrisicoverzekering", velden:[["Verzekeraar", ""], ["Polisnummer", "", "Staat op het polisblad"], ["Wie krijgt het geld", "De begunstigde, staat ook op de polis"]]},
    {naam:"Pensioen", velden:[["Pensioenfonds of verzekeraar", "Bijvoorbeeld: ABP, PFZW"], ["Klantnummer", "", "Op mijnpensioenoverzicht.nl zie je al je pensioenen op een rij"], ["Partnerpensioen", "Ja of nee, en voor wie"]]},
    {naam:"Lijfrente of banksparen", velden:[["Bij wie", ""], ["Contractnummer", ""], ["Wie krijgt het", ""]]},
  ],
  "Huis en vaste lasten": [
    {naam:"Hypotheek of huur", velden:[["Bij wie", "Bank of verhuurder"], ["Lening- of contractnummer", "", "Staat op het jaaroverzicht of het huurcontract"], ["Wat moet ermee gebeuren", ""]]},
    {naam:"Energie en water", velden:[["Leverancier", ""], ["Klantnummer", "", "Staat op de jaarafrekening of in de app"], ["Wat moet ermee gebeuren", "Bijvoorbeeld: op naam van ... zetten"]]},
    {naam:"Abonnement", velden:[["Wat", "Bijvoorbeeld: telefoon, internet, sportschool, streaming, krant"], ["Bij wie", ""], ["Hoe zeg je het op", "Bijvoorbeeld: online bij Mijn account, of bellen"]]},
    {naam:"Sleutels", velden:[["Welke sleutels", ""], ["Waar liggen ze", ""], ["Wie heeft een reservesleutel", ""]]},
    {naam:"Auto of vervoer", velden:[["Kenteken of soort", ""], ["Waar staan de papieren", ""], ["Wat moet ermee gebeuren", ""]]},
  ],
  "Digitaal": [
    {naam:"Telefoon", velden:[["Welk toestel", ""], ["Hoe kom je erin", "Bijvoorbeeld: de code staat in de wachtwoordmanager"]]},
    {naam:"E-mailadres", velden:[["Adres", ""], ["Bij welke dienst", "Bijvoorbeeld: Gmail, Outlook"], ["Hoe kom je erin", ""]]},
    {naam:"Wachtwoordmanager", velden:[["Welke", "Bijvoorbeeld: 1Password, Bitwarden, iCloud-sleutelhanger"], ["Hoe kom je erin", "Bijvoorbeeld: noodtoegang ingesteld voor ...", "Veel wachtwoordmanagers hebben een functie voor noodtoegang"]]},
    {naam:"Foto's en bestanden", velden:[["Waar staan ze", "Bijvoorbeeld: iCloud, Google Foto's, harde schijf in de kast"], ["Wat moet ermee gebeuren", ""]]},
    {naam:"Sociale media", velden:[["Welke accounts", ""], ["Wat moet ermee gebeuren", "Bijvoorbeeld: herdenkingspagina maken, of verwijderen"]]},
  ],
  "Wensen": [
    {naam:"Afscheid", velden:[["Wat vind je belangrijk", ""], ["Begraven of cremeren", ""], ["Muziek of teksten", ""]]},
    {naam:"Persoonlijke spullen", velden:[["Wat", ""], ["Voor wie", ""]]},
    {naam:"Huisdieren", velden:[["Naam en soort", ""], ["Wie zorgt ervoor", ""], ["Dierenarts", ""]]},
    {naam:"Een boodschap", velden:[["Voor wie", ""]]},
  ],
  "Belangrijke mensen": [
    {naam:"Contactpersoon", velden:[["Naam", ""], ["Wie is het", "Bijvoorbeeld: notaris, adviseur, huisarts, vriend"], ["Telefoon of e-mail", ""], ["Waarvoor kun je diegene bellen", ""]]},
  ],
};
