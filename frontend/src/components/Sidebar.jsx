import { useState, useEffect } from "react";
import { Link, useLocation } from "react-router-dom";
import api from "../services/api";

import {
  LayoutDashboard,
  Cloud,
  ShieldCheck,
  FileText,
  Settings,
  Activity,
  Search,
  Network,
  Users,
  Menu,
  X,
  Server,
  Database,
  HardDrive,
  Layers,
  Wrench,
  CheckCircle2,
  Link2,
} from "lucide-react";

import "./Sidebar.css";


function Sidebar() {

  const location = useLocation();

  const [mobile, setMobile] = useState(
    window.innerWidth < 768
  );

  const [open, setOpen] = useState(false);
  const [awsStatus, setAwsStatus] = useState("loading");




  // ============================================================
  // RESPONSIVE SIDEBAR
  // ============================================================

  useEffect(() => {

    const resize = () => {

      setMobile(window.innerWidth < 768);

      if (window.innerWidth >= 768) {
        setOpen(false);
      }

    };

    window.addEventListener("resize", resize);

    return () => {
      window.removeEventListener("resize", resize);
    };

  }, []);

  useEffect(() => {
    let active = true;

    const loadAwsStatus = async () => {
      try {
        const response = await api.get("/aws/accounts");
        const accounts = Array.isArray(response.data?.accounts)
          ? response.data.accounts
          : [];

        if (active) {
          setAwsStatus(accounts.length > 0 ? "connected" : "disconnected");
        }
      } catch {
        if (active) {
          setAwsStatus("unavailable");
        }
      }
    };

    loadAwsStatus();

    const handleStatusUpdate = () => loadAwsStatus();
    window.addEventListener("aws-account-status-updated", handleStatusUpdate);

    return () => {
      active = false;
      window.removeEventListener("aws-account-status-updated", handleStatusUpdate);
    };
  }, [location.pathname]);

  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);


  // ============================================================
  // SIDEBAR MENU (LOGICALLY GROUPED)
  // ============================================================

  const menuSections = [
    {
      title: "Overview & Analysis",
      items: [
        {
          name: "Dashboard",
          path: "/dashboard",
          icon: <LayoutDashboard size={18} />,
        },
        {
          name: "Findings",
          path: "/findings",
          icon: <Search size={18} />,
        },
        {
          name: "Security Graph",
          path: "/security-graph",
          icon: <Network size={18} />,
        },
        {
          name: "Cloud Scans",
          path: "/history",
          icon: <Cloud size={18} />,
        },
      ],
    },
    {
      title: "AWS Inventory",
      items: [
        {
          name: "EC2 Instances",
          path: "/ec2-instances",
          icon: <Server size={18} />,
        },
        {
          name: "S3 Buckets",
          path: "/s3-resources",
          icon: <Database size={18} />,
        },
        {
          name: "RDS Databases",
          path: "/rds-resources",
          icon: <HardDrive size={18} />,
        },
        {
          name: "VPC & Networks",
          path: "/network-resources",
          icon: <Layers size={18} />,
        },
        {
          name: "IAM Management",
          path: "/iam-management",
          icon: <Users size={18} />,
        },
      ],
    },
    {
      title: "Posture & Governance",
      items: [
        {
          name: "Remediation",
          path: "/remediation",
          icon: <Wrench size={18} />,
        },
        {
          name: "Compliance",
          path: "/compliance",
          icon: <CheckCircle2 size={18} />,
        },
        {
          name: "Security Center",
          path: "/security-center",
          icon: <ShieldCheck size={18} />,
        },
        {
          name: "Reports",
          path: "/reports",
          icon: <FileText size={18} />,
        },
      ],
    },
    {
      title: "Management",
      items: [
        {
          name: "AWS Accounts",
          path: "/connect-aws",
          icon: <Link2 size={18} />,
        },
        {
          name: "Team Members",
          path: "/team-members",
          icon: <Users size={18} />,
        },
        {
          name: "Usage & Quota",
          path: "/usage",
          icon: <Activity size={18} />,
        },
        {
          name: "Settings",
          path: "/settings",
          icon: <Settings size={18} />,
        },
      ],
    },
  ];


  // ============================================================
  // ACTIVE MENU
  // ============================================================

  const isActive = (path) => {

    if (path === "/dashboard") {
      return location.pathname === "/dashboard";
    }

    return (
      location.pathname === path ||
      location.pathname.startsWith(`${path}/`)
    );

  };





  // ============================================================
  // RENDER
  // ============================================================

  return (

    <>

      {/* ======================================================
          MOBILE MENU BUTTON
          ====================================================== */}

      {mobile && (

        <button
          type="button"
          className="menu-btn"
          onClick={() => setOpen(!open)}
          aria-label={open ? "Close navigation menu" : "Open navigation menu"}
          aria-expanded={open}
        >
          {open ? <X size={20} /> : <Menu size={20} />}
        </button>

      )}


      {mobile && open && (
        <button
          type="button"
          className="sidebar-backdrop"
          aria-label="Close navigation menu"
          onClick={() => setOpen(false)}
        />
      )}

      {/* ======================================================
          SIDEBAR
          ====================================================== */}

      <aside
        className={`sidebar ${
          mobile
            ? open
              ? "open"
              : "closed"
            : ""
        }`}
      >

        {/* ====================================================
            SIDEBAR TOP
            ==================================================== */}

        <div>

          {/* BRAND */}

          <div className="logo" title="CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)" aria-label="CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)">
            <div className="logo-icon">
              <ShieldCheck size={22} aria-hidden="true" />
            </div>
            <div className="logo-info">
              <span className="logo-title">CLOUDGAURD</span>
              <span className="logo-badge">Enterprise</span>
            </div>
          </div>


          {/* ==================================================
              AWS CONNECTION STATUS
              ================================================== */}

          <Link
            to="/connect-aws"
            className={`connection-status is-${awsStatus}`}
            aria-live="polite"
            title="Manage AWS Accounts &amp; Connection Status"
            onClick={() => {
              if (mobile) setOpen(false);
            }}
          >
            <Activity size={15} aria-hidden="true" />

            <span className="connection-text">{
              awsStatus === "connected"
                ? "AWS Connected"
                : awsStatus === "disconnected"
                  ? "AWS Not Connected"
                  : awsStatus === "unavailable"
                    ? "AWS Unavailable"
                    : "Checking AWS..."
            }</span>

            <span className="connection-dot" aria-hidden="true"></span>
          </Link>


          {/* ==================================================
              NAVIGATION
              ================================================== */}

          <nav className="sidebar-menu" aria-label="Main navigation">

            {menuSections.map((section) => (
              <div key={section.title} className="sidebar-section">
                <span className="sidebar-section-label">{section.title}</span>
                {section.items.map((item) => (
                  <Link
                    key={item.name}
                    to={item.path}
                    className={
                      isActive(item.path)
                        ? "active"
                        : ""
                    }
                    aria-current={isActive(item.path) ? "page" : undefined}
                    onClick={() => {
                      if (mobile) {
                        setOpen(false);
                      }
                    }}
                  >
                    <span className="sidebar-icon">
                      {item.icon}
                    </span>
                    <span>
                      {item.name}
                    </span>
                  </Link>
                ))}
              </div>
            ))}

          </nav>

        </div>


        {/* ====================================================
            SIDEBAR FOOTER
            ==================================================== */}

        <div className="sidebar-footer">





          {/* VERSION */}

          <div className="version">
            CLOUDGAURD v2.0
          </div>

        </div>

      </aside>

    </>

  );

}


export default Sidebar;