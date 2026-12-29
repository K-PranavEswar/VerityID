import { Link } from "react-router-dom";
import { ArrowRight, ScanFace, BadgeCheck, Activity } from "lucide-react";
import { PublicHeader, Footer } from "../components/Common";
import Fingerprint from "../components/Fingerprint";
import { useSession } from "../context/Session";

const features = [
  [
    ScanFace,
    "Verify your identity",
    "VerityID checks your details for conflicting records and suspicious connections.",
  ],
  [
    BadgeCheck,
    "Prove it privately",
    "Your digital credential lets you prove ownership without sharing the details behind it.",
  ],
  [
    Activity,
    "Monitor access",
    "Review sign-ins, spot unusual activity and see which applications use your identity.",
  ],
];
export default function Landing() {
  const { user } = useSession();
  return (
    <div className="landing">
      <PublicHeader />
      <main>
        <section className="wide hero">
          <div className="hero-copy">
            <div className="eyebrow">
              <span className="rule" />
              Identity security
            </div>
            <h1>
              Your identity,
              <br />
              <em>in your hands.</em>
            </h1>
            <p>
              Verify your identity, manage your digital credential and stay in
              control of access across connected apps.
            </p>
            <div className="actions">
              {user ? (
                <Link className="button primary" to="/workspace">
                  Open dashboard <ArrowRight size={17} />
                </Link>
              ) : (
                <>
                  <Link className="button primary" to="/register">
                    Create account <ArrowRight size={17} />
                  </Link>
                  <Link className="button" to="/login">
                    Sign in
                  </Link>
                </>
              )}
            </div>
          </div>
          <Fingerprint />
        </section>
        <section
          className="wide features"
          id="features"
          aria-label="How it works"
        >
          {features.map(([Icon, name, text]) => (
            <article key={name}>
              <div className="featureicon">
                <Icon size={23} />
              </div>
              <h2>{name}</h2>
              <p>{text}</p>
            </article>
          ))}
        </section>
      </main>
      <Footer />
    </div>
  );
}
