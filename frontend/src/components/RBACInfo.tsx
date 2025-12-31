import { useQuery } from "@tanstack/react-query";
import { AlertCircle, Lock, Shield } from "lucide-react";
import { useState } from "react";

import { UserPublic } from "@/client";
import { OpenAPI } from "@/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

/**
 * RBAC Information Component
 * 
 * Displays user role, clearance level, and available permissions.
 * Implements security rules from rules_Copilot.txt
 */

interface RBACInfo {
  user_id: string;
  email: string;
  role: string;
  clearance_level: number;
  is_superuser: boolean;
  disclaimer: string;
}

const CLEARANCE_LEVELS = {
  1: { name: "UNCLASSIFIED", color: "bg-green-100 text-green-800" },
  2: { name: "RESTRICTED", color: "bg-blue-100 text-blue-800" },
  3: { name: "CONFIDENTIAL", color: "bg-yellow-100 text-yellow-800" },
  4: { name: "SECRET", color: "bg-orange-100 text-orange-800" },
  5: { name: "TOP SECRET", color: "bg-red-100 text-red-800" },
};

const ROLE_PERMISSIONS: Record<string, { permissions: string[]; maxClearance: number }> = {
  admin: {
    permissions: ["CHAT", "DOC_QA", "REPORTS", "TASKS", "ADMIN"],
    maxClearance: 5,
  },
  commander: {
    permissions: ["CHAT", "DOC_QA", "REPORTS", "TASKS"],
    maxClearance: 4,
  },
  analyst: {
    permissions: ["CHAT", "DOC_QA", "REPORTS", "TASKS"],
    maxClearance: 3,
  },
  operator: {
    permissions: ["CHAT", "DOC_QA", "TASKS"],
    maxClearance: 2,
  },
  training: {
    permissions: ["CHAT", "DOC_QA", "TASKS"],
    maxClearance: 2,
  },
  view_only: {
    permissions: ["CHAT", "DOC_QA"],
    maxClearance: 1,
  },
};

export function RBACInfoComponent() {
  const [showDetails, setShowDetails] = useState(false);

  // Fetch RBAC info from backend
  const { data: rbacInfo, isLoading, error } = useQuery<RBACInfo>({
    queryKey: ["rbac-info"],
    queryFn: async () => {
      const response = await fetch(`${OpenAPI.BASE}/ai/rbac-info`, {
        headers: {
          Authorization: `Bearer ${OpenAPI.TOKEN}`,
        },
      });
      if (!response.ok) throw new Error("Failed to fetch RBAC info");
      return response.json();
    },
  });

  if (isLoading) {
    return <div className="p-4">Loading security profile...</div>;
  }

  if (error) {
    return (
      <Alert variant="destructive">
        <AlertCircle className="h-4 w-4" />
        <AlertTitle>Error</AlertTitle>
        <AlertDescription>Failed to load RBAC information</AlertDescription>
      </Alert>
    );
  }

  if (!rbacInfo) return null;

  const roleData = ROLE_PERMISSIONS[rbacInfo.role] || {
    permissions: [],
    maxClearance: 0,
  };
  const clearanceInfo = CLEARANCE_LEVELS[rbacInfo.clearance_level as keyof typeof CLEARANCE_LEVELS];

  return (
    <Card className="border-2 border-blue-200">
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-blue-600" />
              Security Profile
            </CardTitle>
            <CardDescription>Role-Based Access Control (RBAC) Information</CardDescription>
          </div>
          <button
            onClick={() => setShowDetails(!showDetails)}
            className="text-sm text-blue-600 hover:text-blue-800 underline"
          >
            {showDetails ? "Hide Details" : "Show Details"}
          </button>
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {/* Disclaimer */}
        <Alert className="border-yellow-200 bg-yellow-50">
          <AlertCircle className="h-4 w-4 text-yellow-600" />
          <AlertTitle>Advisory Notice</AlertTitle>
          <AlertDescription className="text-yellow-800">
            {rbacInfo.disclaimer}
          </AlertDescription>
        </Alert>

        {/* User Info */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="text-sm font-medium text-gray-700">Email</label>
            <p className="text-lg font-semibold text-gray-900">{rbacInfo.email}</p>
          </div>
          <div>
            <label className="text-sm font-medium text-gray-700">User ID</label>
            <p className="font-mono text-sm text-gray-600">{rbacInfo.user_id.substring(0, 8)}...</p>
          </div>
        </div>

        {/* Role & Clearance */}
        <div className="space-y-4">
          <div>
            <label className="text-sm font-medium text-gray-700 mb-2 block">Role</label>
            <div className="flex gap-2">
              <Badge variant="default" className="text-base py-2 px-3">
                {rbacInfo.role.toUpperCase()}
              </Badge>
              {rbacInfo.is_superuser && (
                <Badge variant="destructive" className="text-base py-2 px-3">
                  SUPERUSER
                </Badge>
              )}
            </div>
          </div>

          <div>
            <label className="text-sm font-medium text-gray-700 mb-2 block">Clearance Level</label>
            <div className="flex items-center gap-3">
              <Badge className={`text-base py-2 px-3 ${clearanceInfo?.color}`}>
                {clearanceInfo?.name}
              </Badge>
              <div className="text-sm text-gray-600">Level {rbacInfo.clearance_level}/5</div>
            </div>
            <Progress
              value={(rbacInfo.clearance_level / 5) * 100}
              className="mt-2"
            />
          </div>
        </div>

        {/* Permissions */}
        {showDetails && (
          <Tabs defaultValue="permissions" className="space-y-4">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="permissions">Permissions</TabsTrigger>
              <TabsTrigger value="restrictions">Restrictions</TabsTrigger>
            </TabsList>

            <TabsContent value="permissions" className="space-y-3">
              <p className="text-sm font-medium text-gray-700">Available Operations</p>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
                {roleData.permissions.map((perm) => (
                  <Badge key={perm} variant="secondary" className="justify-center py-2">
                    {perm}
                  </Badge>
                ))}
              </div>

              <div className="mt-4 p-3 bg-blue-50 rounded border border-blue-200">
                <p className="text-sm text-blue-900">
                  <Lock className="inline h-4 w-4 mr-2" />
                  Maximum clearance accessible: Level {roleData.maxClearance}
                </p>
              </div>
            </TabsContent>

            <TabsContent value="restrictions" className="space-y-3">
              <p className="text-sm font-medium text-gray-700">Access Restrictions</p>
              <div className="space-y-2">
                {rbacInfo.clearance_level < 3 && (
                  <div className="p-3 bg-yellow-50 rounded border border-yellow-200">
                    <p className="text-sm text-yellow-900">
                      ⚠️ Cannot access CONFIDENTIAL or above documents
                    </p>
                  </div>
                )}
                {rbacInfo.clearance_level < 4 && (
                  <div className="p-3 bg-orange-50 rounded border border-orange-200">
                    <p className="text-sm text-orange-900">
                      ⚠️ Cannot access SECRET or above documents
                    </p>
                  </div>
                )}
                {rbacInfo.clearance_level < 5 && (
                  <div className="p-3 bg-red-50 rounded border border-red-200">
                    <p className="text-sm text-red-900">
                      ⚠️ Cannot access TOP SECRET documents
                    </p>
                  </div>
                )}
                {rbacInfo.role === "view_only" && (
                  <div className="p-3 bg-blue-50 rounded border border-blue-200">
                    <p className="text-sm text-blue-900">
                      🔒 Read-only access - Cannot perform write operations
                    </p>
                  </div>
                )}
              </div>
            </TabsContent>
          </Tabs>
        )}

        {/* Security Notice */}
        <Alert>
          <Shield className="h-4 w-4" />
          <AlertTitle>Security Notice</AlertTitle>
          <AlertDescription className="space-y-2">
            <p>• All activities are logged and audited</p>
            <p>• Unauthorized access attempts will be recorded</p>
            <p>• Never share access credentials</p>
            <p>• Report security incidents immediately</p>
          </AlertDescription>
        </Alert>
      </CardContent>
    </Card>
  );
}

/**
 * Permission Check Component
 * 
 * Conditionally render UI elements based on user role/clearance
 */

interface PermissionGuardProps {
  requiredRole?: string;
  requiredClearance?: number;
  fallback?: React.ReactNode;
  children: React.ReactNode;
}

export function PermissionGuard({
  requiredRole,
  requiredClearance,
  fallback,
  children,
}: PermissionGuardProps) {
  const { data: rbacInfo } = useQuery<RBACInfo>({
    queryKey: ["rbac-info"],
    queryFn: async () => {
      const response = await fetch(`${OpenAPI.BASE}/ai/rbac-info`, {
        headers: {
          Authorization: `Bearer ${OpenAPI.TOKEN}`,
        },
      });
      if (!response.ok) throw new Error("Failed to fetch RBAC info");
      return response.json();
    },
  });

  if (!rbacInfo) return null;

  const hasRole = !requiredRole || rbacInfo.role === requiredRole;
  const hasClearance =
    !requiredClearance || rbacInfo.clearance_level >= requiredClearance;

  const hasAccess = hasRole && hasClearance;

  return hasAccess ? children : fallback || null;
}
