
/*
  ADMIN AUTH — MOTEUR COMMUN
  Version 1.0
  Supabase APP AUTRE
*/

(function () {
  "use strict";

  const CONFIG = {
    supabaseUrl: "https://owtqtwktvrkblvzzpezz.supabase.co",
    supabaseKey: "sb_publishable_zxwuWmbs7i7oJTfVnV2v2w_qvAe8bWU",
    application: "",
    redirectOnDenied: false
  };

  let client = null;
  let utilisateur = null;
  let autorise = false;

  function initialiser(options = {}) {
    CONFIG.application = options.application || "";

    if (!CONFIG.application) {
      throw new Error("Identifiant de l'application manquant.");
    }

    if (!window.supabase) {
      throw new Error("La bibliothèque Supabase doit être chargée avant admin-auth.js.");
    }

    client = window.supabase.createClient(
      CONFIG.supabaseUrl,
      CONFIG.supabaseKey
    );

    return client;
  }

  async function verifierAcces() {
    if (!client) {
      throw new Error("Le moteur ADMIN AUTH n'est pas initialisé.");
    }

    const { data: sessionData, error: sessionError } =
      await client.auth.getSession();

    if (sessionError) throw sessionError;

    const session = sessionData.session;

    if (!session) {
      utilisateur = null;
      autorise = false;
      return { connecte: false, autorise: false };
    }

    const user = session.user;

    const { data: profil, error: profilError } = await client
      .from("app_utilisateurs")
      .select("user_id,email,nom,prenom,super_admin")
      .eq("user_id", user.id)
      .maybeSingle();

    if (profilError) throw profilError;

    if (!profil) {
      await deconnecter();
      return { connecte: false, autorise: false, raison: "Utilisateur inconnu" };
    }

    const { data: droit, error: droitError } = await client
      .from("app_autorisations")
      .select("actif")
      .eq("user_id", user.id)
      .eq("application", CONFIG.application)
      .maybeSingle();

    if (droitError) throw droitError;

    utilisateur = profil;
    autorise = profil.super_admin === true || droit?.actif === true;

    return {
      connecte: true,
      autorise,
      superAdmin: profil.super_admin === true,
      utilisateur: profil
    };
  }


async function connecter(email, motDePasse) {
  if (!client) {
    throw new Error("Moteur non initialisé.");
  }

  const { error } = await client.auth.signInWithPassword({
    email,
    password: motDePasse
  });

  if (error) throw error;

  const resultat = await verifierAcces();

  // On conserve la session même si l'accès à l'application
  // n'est pas encore autorisé : l'utilisateur pourra demander un accès.

  return resultat;
}



async function demanderAcces(message = "") {
  if (!client) {
    throw new Error("Moteur non initialisé.");
  }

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

  if (!data || !data.success) {
    throw new Error(data?.error || "Impossible d'enregistrer la demande.");
  }

  return data;
}


  async function deconnecter() {
    utilisateur = null;
    autorise = false;

    if (client) {
      await client.auth.signOut();
    }
  }

  function obtenirClient() {
    return client;
  }

  
function surveillerSession(callback) {
  if (!client) {
    throw new Error("Moteur non initialisé.");
  }

  return client.auth.onAuthStateChange(async (event, session) => {
    if (typeof callback === "function") {
      callback({
        evenement: event,
        session: session,
        connecte: !!session
      });
    }
  });
}
  function obtenirUtilisateur() {
    return utilisateur;
  }

function estSuperAdmin() {
  return utilisateur?.super_admin === true;
}


window.AdminAuth = {
  initialiser,
  verifierAcces,
  connecter,
  demanderAcces,
  deconnecter,
  protegerApplication,
  surveillerSession,
  obtenirClient,
  obtenirUtilisateur,
  estSuperAdmin,
  version: "1.0"
};

async function protegerApplication(options = {}) {
  const resultat = await verifierAcces();

  if (!resultat.connecte) {
    if (typeof options.surConnexionRequise === "function") {
      options.surConnexionRequise();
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

})();
