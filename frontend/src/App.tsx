import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { EASE_OUT } from "./lib/motion";
import { A2a } from "./pages/A2a";
import { Agents } from "./pages/Agents";
import { Ans } from "./pages/Ans";
import { Approvals } from "./pages/Approvals";
import { Audit } from "./pages/Audit";
import { Identity } from "./pages/Identity";
import { Jit } from "./pages/Jit";
import { Mcp } from "./pages/Mcp";
import { Overview } from "./pages/Overview";
import { Policies } from "./pages/Policies";
import { System } from "./pages/System";
import { Threats } from "./pages/Threats";
import { Workflow } from "./pages/Workflow";
import { Shell, useRoute } from "./shell/Shell";

/**
 * PRECISION Operations Console.
 *
 * Every page reads the live IAM API (and the ANS service) and renders the
 * server's answer, including its refusals. The console decides nothing: it
 * offers actions and shows what the PDP, the Session Authority and the HITL
 * service permitted. There is no client-side permission model to drift.
 */
export default function App() {
  const [route, go] = useRoute();
  const page = (() => {
    switch (route) {
      case "workflow": return <Workflow go={go} />;
      case "agents": return <Agents />;
      case "identity": return <Identity />;
      case "ans": return <Ans />;
      case "policies": return <Policies />;
      case "jit": return <Jit />;
      case "approvals": return <Approvals />;
      case "a2a": return <A2a />;
      case "mcp": return <Mcp />;
      case "threats": return <Threats />;
      case "audit": return <Audit />;
      case "system": return <System />;
      default: return <Overview go={go} />;
    }
  })();
  // `reducedMotion="user"`: every transform animation is dropped when the
  // operating system asks for reduced motion; opacity changes remain.
  return (
    <MotionConfig reducedMotion="user">
      <Shell route={route} go={go}>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div key={route} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6, transition: { duration: 0.14 } }}
                      transition={{ duration: 0.38, ease: EASE_OUT }}>
            {page}
          </motion.div>
        </AnimatePresence>
      </Shell>
    </MotionConfig>
  );
}
