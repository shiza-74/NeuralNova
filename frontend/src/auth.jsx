import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, setLoggedOutHandler, tokens } from "./api.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(tokens.access ? tokens.user || "admin" : null);

  const logout = useCallback(() => {
    tokens.clear();
    setUser(null);
  }, []);

  useEffect(() => setLoggedOutHandler(() => setUser(null)), []);

  const login = useCallback(async (username, password) => {
    const data = await api.login(username, password);
    tokens.save(data);
    setUser(data.username);
  }, []);

  const value = useMemo(() => ({ user, login, logout }), [user, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
