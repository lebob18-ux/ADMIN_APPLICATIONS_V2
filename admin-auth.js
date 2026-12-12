
/*
  ADMIN AUTH — MOTEUR COMMUN
  Version 1.1
  Supabase APP AUTRE
*/

(function () {
  "use strict";

  const CONFIG = {
    supabaseUrl: "https://owtqtwktvrkblvzzpezz.supabase.co",
    supabaseKey: "sb_publishable_zxwuWmbs7I7oJTfVnV2v2w_qvAe8bWU",
    application: "",
    redirectOnDenied: false
  };

  let client = null;
  let utilisateur = null;
  let autorise = false;

  /* ================= INITIALISATION ================= */

 
function initialiser(options = {}) {
  const application = String(options.application || "").trim();

  if (!application) {
    throw new Error("Identifiant de l'application manquant.");
  }

  if (!window.supabase) {
    throw new Error(
      "La bibliothèque Supabase doit être chargée avant admin-auth.js."
    );
  }

  const persistSession = options.persistSession !== false;

  if (
    client &&
    CONFIG.application === application &&
    client.__adminAuthPersistSession === persistSession
  ) {
    return client;
  }

  CONFIG.application = application;

  client = window.supabase.createClient(
    CONFIG.supabaseUrl,
    CONFIG.supabaseKey,
    {
      auth: {
        persistSession: persistSession,
        autoRefreshToken: true,
        detectSessionInUrl: true
      }
    }
  );

  client.__adminAuthPersistSession = persistSession;

  utilisateur = null;
  autorise = false;

  return client;
}

  function verifierInitialisation() {
    if (!client) {
      throw new Error("Le moteur ADMIN AUTH n'est pas initialisé.");
    }
  }

  /* ================= VÉRIFICATION DES DROITS ================= */

  async function verifierAcces() {
    verifierInitialisation();

    const { data: sessionData, error: sessionError } =
      await client.auth.getSession();

    if (sessionError) throw sessionError;

    const session = sessionData.session;

    if (!session) {
      utilisateur = null;
      autorise = false;

      return {
        connecte: false,
        autorise: false,
        superAdmin: false,
        utilisateur: null
      };
    }

    const user = session.user;

    const { data: profil, error: profilError } =
      await client
        .from("app_utilisateurs")
        .select("user_id,email,nom,prenom,super_admin")
        .eq("user_id", user.id)
        .maybeSingle();

    if (profilError) throw profilError;

    if (!profil) {
      await deconnecter();

      return {
        connecte: false,
        autorise: false,
        superAdmin: false,
        utilisateur: null,
        raison: "Utilisateur inconnu"
      };
    }

    const { data: droit, error: droitError } =
      await client
        .from("app_autorisations")
        .select("actif")
        .eq("user_id", user.id)
        .eq("application", CONFIG.application)
        .maybeSingle();

    if (droitError) throw droitError;

    utilisateur = profil;

    autorise =
      profil.super_admin === true ||
      droit?.actif === true;

    return {
      connecte: true,
      autorise: autorise,
      superAdmin: profil.super_admin === true,
      utilisateur: profil
    };
  }

  /* ================= CONNEXION ================= */

  async function connecter(email, motDePasse) {
    verifierInitialisation();

    email = String(email || "").trim();

    if (!email || !motDePasse) {
      throw new Error("Adresse e-mail et mot de passe obligatoires.");
    }

    const { error } = await client.auth.signInWithPassword({
      email: email,
      password: motDePasse
    });

    if (error) throw error;

    return await verifierAcces();
  }

  /* ================= INSCRIPTION ================= */

  async function inscrire(email, motDePasse, nom, prenom) {
    verifierInitialisation();

    email = String(email || "").trim();
    nom = String(nom || "").trim();
    prenom = String(prenom || "").trim();

    if (!email || !motDePasse || !nom || !prenom) {
      throw new Error("Tous les champs d'inscription sont obligatoires.");
    }

    if (motDePasse.length < 6) {
      throw new Error("Le mot de passe doit contenir au moins 6 caractères.");
    }

    const { data, error } = await client.auth.signUp({
      email: email,
      password: motDePasse,
      options: {
        data: {
          nom: nom,
          prenom: prenom
        }
      }
    });

    if (error) throw error;

    if (data.session) {
      await verifierAcces();
    }

    return {
      success: true,
      utilisateur: data.user,
      session: data.session,
      confirmationRequise: !data.session
    };
  }

  /* ================= DEMANDE D'ACCÈS ================= */

  async function demanderAcces(message = "") {
    verifierInitialisation();

    const resultat = await verifierAcces();

    if (!resultat.connecte) {
      throw new Error("Connecte-toi avant de demander un accès.");
    }

    if (resultat.autorise) {
      throw new Error("Tu possèdes déjà un accès à cette application.");
    }

    const { data, error } = await client.functions.invoke(
      "admin-demande-acces",
      {
        body: {
          application: CONFIG.application,
          message: String(message || "").trim()
        }
      }
    );

    if (error) throw error;

    if (!data || data.success !== true) {
      throw new Error(
        data?.error || "Impossible d'enregistrer la demande."
      );
    }

    return data;
  }

  /* ================= DÉCONNEXION ================= */

  async function deconnecter() {
    utilisateur = null;
    autorise = false;

    if (client) {
      const { error } = await client.auth.signOut();
      if (error) throw error;
    }

    return true;
  }

  /* ================= SURVEILLANCE SESSION ================= */

  function surveillerSession(callback) {
    verifierInitialisation();

    return client.auth.onAuthStateChange((event, session) => {
      utilisateur = null;
      autorise = false;

      if (typeof callback === "function") {
        callback({
          evenement: event,
          session: session,
          connecte: !!session
        });
      }
    });
  }

  /* ================= PROTECTION APPLICATION ================= */

  async function protegerApplication(options = {}) {
    const resultat = await verifierAcces();

    if (!resultat.connecte) {
      if (typeof options.surConnexionRequise === "function") {
        options.surConnexionRequise(resultat);
      }

      return false;
    }

    if (!resultat.autorise) {
      if (typeof options.surAccesRefuse === "function") {
        options.surAccesRefuse(resultat);
      }

      return false;
    }

    if (typeof options.surAccesAutorise === "function") {
      options.surAccesAutorise(resultat);
    }

    return true;
  }

  /* ================= INFORMATIONS ================= */

  function obtenirClient() {
    return client;
  }

  function obtenirUtilisateur() {
    return utilisateur;
  }

  function obtenirApplication() {
    return CONFIG.application;
  }

  function estSuperAdmin() {
    return utilisateur?.super_admin === true;
  }

  function estAutorise() {
    return autorise === true;
  }

  function estConnecte() {
    return utilisateur !== null;
  }

  /* ================= API PUBLIQUE ================= */

  window.AdminAuth = {
    initialiser,
    verifierAcces,
    connecter,
    inscrire,
    demanderAcces,
    deconnecter,
    protegerApplication,
    surveillerSession,
    obtenirClient,
    obtenirUtilisateur,
    obtenirApplication,
    estSuperAdmin,
    estAutorise,
    estConnecte,
    version: "1.1"
  };

})();
