
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Microsoft.Win32;

namespace CL34N_PC_INSPECTV1
{
    internal class Program
    {
        // ==========================================
        // CL34N PC INSPECT
        // Advanced Windows System Inspector
        // ==========================================

        private static readonly string SettingsDirectory =
            Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData),
                "CL34N_PC_INSPECT");

        private static readonly string SettingsFile =
            Path.Combine(SettingsDirectory, "settings.json");

        private static int refreshInterval = 3;
        private static int processLimit = 5;
        private static ConsoleColor accent = ConsoleColor.Cyan;

        private static readonly Queue<double> cpuHistory = new();
        private static readonly Queue<double> ramHistory = new();

        private const int HistoryLimit = 30;

        [StructLayout(LayoutKind.Sequential)]
        public class MEMORYSTATUSEX
        {
            public uint dwLength =
                (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));

            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint Low;
            public uint High;
        }

        [DllImport("kernel32.dll")]
        private static extern bool GlobalMemoryStatusEx(
            MEMORYSTATUSEX memory);

        [DllImport("kernel32.dll")]
        private static extern bool GetSystemTimes(
            out FILETIME idle,
            out FILETIME kernel,
            out FILETIME user);

        private class Settings
        {
            public int RefreshInterval { get; set; } = 3;
            public int ProcessLimit { get; set; } = 5;
            public string AccentColor { get; set; } = "Cyan";
        }

        private class ProcessInfo
        {
            public int Id { get; set; }
            public string Name { get; set; } = "Unknown";
            public double MemoryMB { get; set; }
            public double CpuUsage { get; set; }
        }

        private class NetworkInfo
        {
            public long Received { get; set; }
            public long Sent { get; set; }
        }

        // ==========================================
        // SETTINGS
        // ==========================================

        static void LoadSettings()
        {
            try
            {
                if (!File.Exists(SettingsFile))
                    return;

                string json = File.ReadAllText(SettingsFile);

                Settings? settings =
                    JsonSerializer.Deserialize<Settings>(json);

                if (settings == null)
                    return;

                refreshInterval =
                    Math.Clamp(settings.RefreshInterval, 1, 30);

                processLimit =
                    settings.ProcessLimit is 3 or 5 or 10
                        ? settings.ProcessLimit
                        : 5;

                if (Enum.TryParse(
                    settings.AccentColor,
                    out ConsoleColor color))
                {
                    accent = color;
                }
            }
            catch { }
        }

        static void SaveSettings()
        {
            try
            {
                Directory.CreateDirectory(SettingsDirectory);

                Settings settings = new Settings
                {
                    RefreshInterval = refreshInterval,
                    ProcessLimit = processLimit,
                    AccentColor = accent.ToString()
                };

                string json = JsonSerializer.Serialize(
                    settings,
                    new JsonSerializerOptions
                    {
                        WriteIndented = true
                    });

                File.WriteAllText(SettingsFile, json);
            }
            catch
            {
                Console.WriteLine(
                    "\n  Could not save settings.");
            }
        }

        // ==========================================
        // SYSTEM INFORMATION
        // ==========================================

        static ulong ConvertTime(FILETIME time)
        {
            return ((ulong)time.High << 32) | time.Low;
        }

        static double GetCpuUsage()
        {
            try
            {
                if (!GetSystemTimes(
                    out FILETIME idle1,
                    out FILETIME kernel1,
                    out FILETIME user1))
                    return 0;

                Thread.Sleep(400);

                if (!GetSystemTimes(
                    out FILETIME idle2,
                    out FILETIME kernel2,
                    out FILETIME user2))
                    return 0;

                ulong idle =
                    ConvertTime(idle2) - ConvertTime(idle1);

                ulong kernel =
                    ConvertTime(kernel2) - ConvertTime(kernel1);

                ulong user =
                    ConvertTime(user2) - ConvertTime(user1);

                ulong total = kernel + user;

                if (total == 0)
                    return 0;

                return Math.Clamp(
                    (1.0 - (double)idle / total) * 100.0,
                    0, 100);
            }
            catch
            {
                return 0;
            }
        }

        static string GetProcessorName()
        {
            try
            {
                using RegistryKey? key =
                    Registry.LocalMachine.OpenSubKey(
                    @"HARDWARE\DESCRIPTION\System\CentralProcessor\0");

                return key?.GetValue("ProcessorNameString")
                    ?.ToString()?.Trim() ?? "Unknown";
            }
            catch
            {
                return "Unknown";
            }
        }

        static MEMORYSTATUSEX? GetMemory()
        {
            try
            {
                MEMORYSTATUSEX memory = new MEMORYSTATUSEX();

                if (GlobalMemoryStatusEx(memory))
                    return memory;
            }
            catch { }

            return null;
        }

        static string GetLocalIP()
        {
            try
            {
                foreach (NetworkInterface adapter
                    in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (adapter.OperationalStatus !=
                        OperationalStatus.Up)
                        continue;

                    foreach (UnicastIPAddressInformation address
                        in adapter.GetIPProperties().UnicastAddresses)
                    {
                        if (address.Address.AddressFamily ==
                            AddressFamily.InterNetwork &&
                            !IPAddress.IsLoopback(address.Address))
                        {
                            return address.Address.ToString();
                        }
                    }
                }
            }
            catch { }

            return "Unavailable";
        }

        static string GetUptime()
        {
            TimeSpan uptime =
                TimeSpan.FromMilliseconds(Environment.TickCount64);

            return $"{uptime.Days}d {uptime.Hours}h " +
                   $"{uptime.Minutes}m";
        }

        static int GetProcessCount()
        {
            try
            {
                return Process.GetProcesses().Length;
            }
            catch
            {
                return 0;
            }
        }

        // ==========================================
        // PROCESS INSPECTOR
        // ==========================================

        static List<ProcessInfo> GetProcessSnapshot(
            bool measureCpu = false)
        {
            var results = new List<ProcessInfo>();

            var firstSample =
                new Dictionary<int, TimeSpan>();

            var firstMemory =
                new Dictionary<int, double>();

            var firstNames =
                new Dictionary<int, string>();

            Stopwatch timer = Stopwatch.StartNew();

            foreach (Process process in Process.GetProcesses())
            {
                try
                {
                    firstSample[process.Id] =
                        process.TotalProcessorTime;

                    firstMemory[process.Id] =
                        process.WorkingSet64 / 1048576.0;

                    firstNames[process.Id] =
                        process.ProcessName;
                }
                catch { }
                finally
                {
                    process.Dispose();
                }
            }

            if (measureCpu)
                Thread.Sleep(700);

            timer.Stop();

            double elapsed = Math.Max(
                timer.Elapsed.TotalMilliseconds, 1);

            foreach (var item in firstSample)
            {
                try
                {
                    using Process process =
                        Process.GetProcessById(item.Key);

                    double cpu = 0;

                    if (measureCpu)
                    {
                        double difference =
                            (process.TotalProcessorTime -
                             item.Value).TotalMilliseconds;

                        cpu = difference /
                            (elapsed * Environment.ProcessorCount)
                            * 100.0;

                        cpu = Math.Clamp(cpu, 0, 100);
                    }

                    results.Add(new ProcessInfo
                    {
                        Id = item.Key,
                        Name = firstNames[item.Key],
                        MemoryMB = firstMemory[item.Key],
                        CpuUsage = cpu
                    });
                }
                catch { }
            }

            return results;
        }

        static void ShowProcessList(
            List<ProcessInfo> processes,
            bool byCpu)
        {
            var sorted = byCpu
                ? processes.OrderByDescending(p => p.CpuUsage)
                : processes.OrderByDescending(p => p.MemoryMB);

            Console.WriteLine(
                $"  {"PID",-9} {"PROCESS",-27} " +
                $"{(byCpu ? "CPU" : "RAM"),10}");

            Console.WriteLine(
                "  ----------------------------------------------------");

            foreach (ProcessInfo process in
                sorted.Take(processLimit))
            {
                string name = process.Name.Length > 25
                    ? process.Name.Substring(0, 22) + "..."
                    : process.Name;

                Console.Write($"  {process.Id,-9} ");
                Console.Write($"{name,-27} ");

                if (byCpu)
                    Console.WriteLine($"{process.CpuUsage,8:F1}%");
                else
                    Console.WriteLine($"{process.MemoryMB,8:F1} MB");
            }
        }

        static void SearchProcess()
        {
            Console.Clear();
            Header();
            Section("PROCESS SEARCH");

            Console.Write("  Process name: ");

            Console.CursorVisible = true;
            string search = Console.ReadLine() ?? "";
            Console.CursorVisible = false;

            if (string.IsNullOrWhiteSpace(search))
                return;

            var results = GetProcessSnapshot()
                .Where(p => p.Name.Contains(
                    search,
                    StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.MemoryMB)
                .ToList();

            if (results.Count == 0)
            {
                Console.WriteLine(
                    "\n  No matching processes found.");

                Pause();
                return;
            }

            Console.WriteLine();

            foreach (ProcessInfo process in results)
            {
                Console.WriteLine(
                    $"  {process.Name} | PID: {process.Id} | " +
                    $"RAM: {process.MemoryMB:F1} MB");
            }

            Console.Write("\n  Enter PID for details (0 to cancel): ");

            if (int.TryParse(Console.ReadLine(), out int pid) &&
                pid > 0)
            {
                ShowProcessDetails(pid);
            }
        }

        static void ShowProcessDetails(int pid)
        {
            Console.Clear();
            Header();
            Section("PROCESS DETAILS");

            try
            {
                using Process process =
                    Process.GetProcessById(pid);

                Console.WriteLine(
                    $"  Name       : {process.ProcessName}");

                Console.WriteLine(
                    $"  PID        : {process.Id}");

                Console.WriteLine(
                    $"  RAM        : {process.WorkingSet64 / 1048576.0:F2} MB");

                Console.WriteLine(
                    $"  Threads    : {process.Threads.Count}");

                Console.WriteLine(
                    $"  Handles    : {process.HandleCount}");

                Console.WriteLine(
                    $"  Start time : {process.StartTime}");

                try
                {
                    Console.WriteLine(
                        $"  Path       : {process.MainModule?.FileName ?? "Unavailable"}");
                }
                catch
                {
                    Console.WriteLine(
                        "  Path       : Access denied");
                }

                Console.WriteLine(
                    $"\n  Process is responding: " +
                    $"{process.Responding}");
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"  Could not inspect process: {ex.Message}");
            }

            Pause();
        }

        static void ProcessInspector()
        {
            while (true)
            {
                Console.Clear();
                Header();
                Section("PROCESS INSPECTOR");

                Console.WriteLine("  [1] Top RAM consumers");
                Console.WriteLine("  [2] Top CPU consumers");
                Console.WriteLine("  [3] Search process");
                Console.WriteLine("  [4] Change ranking limit");
                Console.WriteLine("  [H] Home");

                Console.Write("\n  Select: ");

                ConsoleKey key = Console.ReadKey(true).Key;

                if (key == ConsoleKey.H)
                    return;

                if (key == ConsoleKey.D1 ||
                    key == ConsoleKey.NumPad1)
                {
                    Console.Clear();
                    Header();
                    Section("TOP RAM CONSUMERS");

                    ShowProcessList(
                        GetProcessSnapshot(),
                        false);

                    Pause();
                }
                else if (key == ConsoleKey.D2 ||
                         key == ConsoleKey.NumPad2)
                {
                    Console.Clear();
                    Header();
                    Section("TOP CPU CONSUMERS");

                    Console.WriteLine(
                        "  Sampling CPU usage...");

                    ShowProcessList(
                        GetProcessSnapshot(true),
                        true);

                    Pause();
                }
                else if (key == ConsoleKey.D3 ||
                         key == ConsoleKey.NumPad3)
                {
                    SearchProcess();
                }
                else if (key == ConsoleKey.D4 ||
                         key == ConsoleKey.NumPad4)
                {
                    Console.WriteLine(
                        "\n  [1] Top 3  [2] Top 5  [3] Top 10");

                    ConsoleKey choice =
                        Console.ReadKey(true).Key;

                    processLimit = choice switch
                    {
                        ConsoleKey.D1 or ConsoleKey.NumPad1 => 3,
                        ConsoleKey.D2 or ConsoleKey.NumPad2 => 5,
                        ConsoleKey.D3 or ConsoleKey.NumPad3 => 10,
                        _ => processLimit
                    };

                    SaveSettings();
                }
            }
        }

        // ==========================================
        // PERFORMANCE HISTORY
        // ==========================================

        static void AddHistory(Queue<double> history, double value)
        {
            history.Enqueue(value);

            while (history.Count > HistoryLimit)
                history.Dequeue();
        }

        static void DrawHistory(Queue<double> history)
        {
            Console.ForegroundColor = accent;

            foreach (double value in history)
            {
                int blocks = Math.Clamp(
                    (int)Math.Round(value / 10), 0, 10);

                Console.Write(blocks == 0
                    ? "."
                    : new string('#', blocks));

                Console.Write(" ");
            }

            Console.ResetColor();
        }

        static void PerformanceMonitor()
        {
            cpuHistory.Clear();
            ramHistory.Clear();

            while (true)
            {
                Console.Clear();
                Header();
                Section("PERFORMANCE HISTORY");

                double cpu = GetCpuUsage();

                MEMORYSTATUSEX? memory = GetMemory();

                double ram = memory?.dwMemoryLoad ?? 0;

                AddHistory(cpuHistory, cpu);
                AddHistory(ramHistory, ram);

                Console.WriteLine(
                    $"\n  CPU CURRENT : {cpu:F1}%");

                DrawHistory(cpuHistory);

                Console.WriteLine(
                    "\n\n  RAM CURRENT : {0:F1}%", ram);

                DrawHistory(ramHistory);

                Console.WriteLine(
                    "\n\n  Each # represents approximately 10% usage.");

                Console.WriteLine(
                    "\n  [R] Refresh  [H] Home");

                ConsoleKey? key = WaitForKey(refreshInterval);

                if (key == ConsoleKey.H)
                    return;
            }
        }

        // ==========================================
        // DISK INSPECTOR
        // ==========================================

        static void DrawBar(double percentage)
        {
            int width = 25;

            int filled = Math.Clamp(
                (int)Math.Round(percentage / 100.0 * width),
                0, width);

            Console.Write("[");

            Console.ForegroundColor =
                percentage >= 85 ? ConsoleColor.Red :
                percentage >= 60 ? ConsoleColor.Yellow :
                ConsoleColor.Green;

            Console.Write(new string('#', filled));

            Console.ForegroundColor = ConsoleColor.DarkGray;

            Console.Write(new string('-', width - filled));

            Console.ResetColor();
            Console.Write("]");
        }

        static void DiskInspector()
        {
            Console.Clear();
            Header();
            Section("DISK INSPECTOR");

            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (!drive.IsReady ||
                        drive.DriveType != DriveType.Fixed)
                        continue;

                    double total =
                        drive.TotalSize / 1073741824.0;

                    double free =
                        drive.AvailableFreeSpace / 1073741824.0;

                    double used = total - free;

                    double usage = total > 0
                        ? used / total * 100
                        : 0;

                    Console.WriteLine(
                        $"\n  DRIVE: {drive.Name}");

                    Console.WriteLine(
                        $"  Label  : {drive.VolumeLabel}");

                    Console.WriteLine(
                        $"  Format : {drive.DriveFormat}");

                    Console.WriteLine(
                        $"  Total  : {total:F2} GB");

                    Console.WriteLine(
                        $"  Used   : {used:F2} GB");

                    Console.WriteLine(
                        $"  Free   : {free:F2} GB");

                    Console.Write("  Usage  : ");

                    DrawBar(usage);

                    Console.WriteLine($" {usage:F1}%");
                }
                catch { }
            }

            Console.WriteLine(
                "\n  Note: This checks capacity, not physical drive health.");

            Pause();
        }

        // ==========================================
        // NETWORK INSPECTOR
        // ==========================================

        static NetworkInfo GetNetworkInfo()
        {
            NetworkInfo info = new NetworkInfo();

            try
            {
                foreach (NetworkInterface adapter
                    in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (adapter.OperationalStatus !=
                        OperationalStatus.Up)
                        continue;

                    var stats = adapter.GetIPStatistics();

                    info.Received += stats.BytesReceived;
                    info.Sent += stats.BytesSent;
                }
            }
            catch { }

            return info;
        }

        static void NetworkInspector()
        {
            Console.Clear();
            Header();
            Section("NETWORK INSPECTOR");

            Console.WriteLine(
                $"  Local IPv4 : {GetLocalIP()}");

            Console.WriteLine(
                "\n  ACTIVE ADAPTERS");

            foreach (NetworkInterface adapter
                in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus !=
                    OperationalStatus.Up)
                    continue;

                Console.WriteLine(
                    $"\n  Name   : {adapter.Name}");

                Console.WriteLine(
                    $"  Type   : {adapter.NetworkInterfaceType}");

                Console.WriteLine(
                    $"  Speed  : {adapter.Speed / 1000000.0:F0} Mbps");

                Console.WriteLine(
                    $"  Status : {adapter.OperationalStatus}");
            }

            Console.WriteLine(
                "\n  Sampling traffic...");

            NetworkInfo first = GetNetworkInfo();

            Thread.Sleep(1000);

            NetworkInfo second = GetNetworkInfo();

            double download =
                Math.Max(0, second.Received - first.Received)
                / 1048576.0;

            double upload =
                Math.Max(0, second.Sent - first.Sent)
                / 1048576.0;

            Section("NETWORK TRAFFIC");

            Console.WriteLine(
                $"  Download : {download:F2} MB/s");

            Console.WriteLine(
                $"  Upload   : {upload:F2} MB/s");

            Console.WriteLine(
                "\n  Traffic includes all active adapters.");

            Pause();
        }

        // ==========================================
        // HARDWARE INFORMATION
        // ==========================================

        static void HardwareInspector()
        {
            Console.Clear();
            Header();
            Section("HARDWARE INFORMATION");

            MEMORYSTATUSEX? memory = GetMemory();

            Console.WriteLine(
                $"  Processor : {GetProcessorName()}");

            Console.WriteLine(
                $"  Logical cores : {Environment.ProcessorCount}");

            if (memory != null)
            {
                Console.WriteLine(
                    $"  Total RAM : {memory.ullTotalPhys / 1073741824.0:F2} GB");

                Console.WriteLine(
                    $"  Free RAM  : {memory.ullAvailPhys / 1073741824.0:F2} GB");
            }

            Console.WriteLine(
                $"\n  Computer  : {Environment.MachineName}");

            Console.WriteLine(
                $"  OS        : {Environment.OSVersion.VersionString}");

            Console.WriteLine(
                $"  64-bit OS : {Environment.Is64BitOperatingSystem}");

            Console.WriteLine(
                $"  64-bit App: {Environment.Is64BitProcess}");

            Console.WriteLine(
                $"  Runtime   : {Environment.Version}");

            Pause();
        }

        // ==========================================
        // SECURITY OVERVIEW
        // ==========================================

        static string GetFirewallStatus(string profile)
        {
            try
            {
                using RegistryKey? key =
                    Registry.LocalMachine.OpenSubKey(
                        $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}");

                object? value = key?.GetValue("EnableFirewall");

                if (value is int enabled)
                    return enabled == 1 ? "Enabled" : "Disabled";

                return "Unknown";
            }
            catch
            {
                return "Unavailable";
            }
        }

        static void SecurityOverview()
        {
            Console.Clear();
            Header();
            Section("SECURITY OVERVIEW");

            Console.WriteLine(
                "  WINDOWS FIREWALL CONFIGURATION");

            Console.WriteLine(
                $"  Domain  : {GetFirewallStatus("DomainProfile")}");

            Console.WriteLine(
                $"  Private : {GetFirewallStatus("StandardProfile")}");

            Console.WriteLine(
                $"  Public  : {GetFirewallStatus("PublicProfile")}");

            Section("SECURITY NOTES");

            Console.WriteLine(
                "  This module reads firewall configuration.");

            Console.WriteLine(
                "  It does not perform malware scans.");

            Console.WriteLine(
                "  For Defender protection details, open");

            Console.WriteLine(
                "  Windows Security > Virus & threat protection.");

            Console.WriteLine(
                "\n  Registry configuration may not reflect");

            Console.WriteLine(
                "  every centrally managed security policy.");

            Pause();
        }

        // ==========================================
        // SYSTEM DIAGNOSTICS
        // ==========================================

        static void Diagnostics()
        {
            Console.Clear();
            Header();
            Section("SYSTEM DIAGNOSTICS");

            double cpu = GetCpuUsage();

            MEMORYSTATUSEX? memory = GetMemory();

            int processCount = GetProcessCount();

            Console.WriteLine(
                $"  CPU Usage       : {cpu:F1}%");

            Console.WriteLine(
                $"  Running Process : {processCount}");

            Console.WriteLine(
                $"  System Uptime   : {GetUptime()}");

            Console.WriteLine(
                $"  Local IPv4      : {GetLocalIP()}");

            if (memory != null)
            {
                Console.WriteLine(
                    $"  RAM Usage       : {memory.dwMemoryLoad}%");

                Console.WriteLine(
                    $"  Available RAM   : " +
                    $"{memory.ullAvailPhys / 1073741824.0:F2} GB");
            }

            Section("RESOURCE STATUS");

            PrintStatus("CPU", cpu < 85);

            PrintStatus(
                "RAM",
                memory != null && memory.dwMemoryLoad < 90);

            PrintStatus(
                "PROCESS ENUMERATION",
                processCount > 0);

            PrintStatus(
                "NETWORK",
                GetLocalIP() != "Unavailable");

            Console.WriteLine(
                "\n  These are basic resource checks, not a");

            Console.WriteLine(
                "  complete security or hardware health test.");

            Pause();
        }

        static void PrintStatus(string name, bool healthy)
        {
            Console.ForegroundColor = healthy
                ? ConsoleColor.Green
                : ConsoleColor.Yellow;

            Console.WriteLine(
                $"  {(healthy ? "[ OK ]" : "[CHECK]")} {name}");

            Console.ResetColor();
        }

        // ==========================================
        // LIVE MONITOR
        // ==========================================

        static void LiveMonitor()
        {
            while (true)
            {
                Console.Clear();

                double cpu = GetCpuUsage();

                MEMORYSTATUSEX? memory = GetMemory();

                Console.ForegroundColor = ConsoleColor.Green;

                Console.WriteLine(
                    "  ● LIVE MONITORING ACTIVE");

                Console.ResetColor();

                Header();

                Section("SYSTEM INFORMATION");

                Console.WriteLine(
                    $"  Computer  : {Environment.MachineName}");

                Console.WriteLine(
                    $"  Windows   : {Environment.OSVersion.VersionString}");

                Console.WriteLine(
                    $"  Processor : {GetProcessorName()}");

                Console.WriteLine(
                    $"  Cores     : {Environment.ProcessorCount}");

                Console.WriteLine(
                    $"  Uptime    : {GetUptime()}");

                Section("PROCESSOR PERFORMANCE");

                Console.Write("  CPU Usage : ");

                DrawBar(cpu);

                Console.WriteLine($" {cpu:F1}%");

                Section("MEMORY PERFORMANCE");

                if (memory != null)
                {
                    double total =
                        memory.ullTotalPhys / 1073741824.0;

                    double available =
                        memory.ullAvailPhys / 1073741824.0;

                    double used = total - available;

                    Console.Write("  RAM Usage : ");

                    DrawBar(memory.dwMemoryLoad);

                    Console.WriteLine(
                        $" {memory.dwMemoryLoad}%");

                    Console.WriteLine(
                        $"  Total     : {total:F2} GB");

                    Console.WriteLine(
                        $"  Used      : {used:F2} GB");

                    Console.WriteLine(
                        $"  Available : {available:F2} GB");
                }

                Section("TOP RAM CONSUMERS");

                foreach (ProcessInfo process in
                    GetProcessSnapshot()
                    .OrderByDescending(p => p.MemoryMB)
                    .Take(3))
                {
                    Console.WriteLine(
                        $"  {process.Name,-22} " +
                        $"{process.MemoryMB,8:F1} MB");
                }

                Section("NETWORK");

                Console.WriteLine(
                    $"  Local IPv4 : {GetLocalIP()}");

                Console.ForegroundColor = ConsoleColor.DarkGray;

                Console.WriteLine(
                    "\n  [R] Refresh  [H] Home  [Q] Exit");

                Console.WriteLine(
                    $"  Refresh interval: {refreshInterval}s");

                Console.ResetColor();

                ConsoleKey? key = WaitForKey(refreshInterval);

                if (key == ConsoleKey.Q)
                    return;

                if (key == ConsoleKey.H)
                    return;
            }
        }

        // ==========================================
        // SETTINGS MENU
        // ==========================================

        static void SettingsMenu()
        {
            while (true)
            {
                Console.Clear();
                Header();
                Section("SETTINGS");

                Console.WriteLine(
                    $"  [1] Refresh interval: {refreshInterval}s");

                Console.WriteLine(
                    $"  [2] Process ranking: Top {processLimit}");

                Console.WriteLine(
                    $"  [3] Accent color: {accent}");

                Console.WriteLine(
                    "  [4] Save settings");

                Console.WriteLine(
                    "  [H] Home");

                Console.Write("\n  Select: ");

                ConsoleKey key = Console.ReadKey(true).Key;

                if (key == ConsoleKey.H)
                    return;

                if (key == ConsoleKey.D1)
                {
                    Console.WriteLine(
                        "\n  [1] 1 second");

                    Console.WriteLine(
                        "  [2] 3 seconds");

                    Console.WriteLine(
                        "  [3] 5 seconds");

                    Console.WriteLine(
                        "  [4] 10 seconds");

                    ConsoleKey choice =
                        Console.ReadKey(true).Key;

                    refreshInterval = choice switch
                    {
                        ConsoleKey.D1 => 1,
                        ConsoleKey.D2 => 3,
                        ConsoleKey.D3 => 5,
                        ConsoleKey.D4 => 10,
                        _ => refreshInterval
                    };
                }
                else if (key == ConsoleKey.D2)
                {
                    Console.WriteLine(
                        "\n  [1] Top 3");

                    Console.WriteLine(
                        "  [2] Top 5");

                    Console.WriteLine(
                        "  [3] Top 10");

                    ConsoleKey choice =
                        Console.ReadKey(true).Key;

                    processLimit = choice switch
                    {
                        ConsoleKey.D1 => 3,
                        ConsoleKey.D2 => 5,
                        ConsoleKey.D3 => 10,
                        _ => processLimit
                    };
                }
                else if (key == ConsoleKey.D3)
                {
                    Console.WriteLine(
                        "\n  [1] Cyan");

                    Console.WriteLine(
                        "  [2] Green");

                    Console.WriteLine(
                        "  [3] Magenta");

                    Console.WriteLine(
                        "  [4] Yellow");

                    ConsoleKey choice =
                        Console.ReadKey(true).Key;

                    accent = choice switch
                    {
                        ConsoleKey.D1 => ConsoleColor.Cyan,
                        ConsoleKey.D2 => ConsoleColor.Green,
                        ConsoleKey.D3 => ConsoleColor.Magenta,
                        ConsoleKey.D4 => ConsoleColor.Yellow,
                        _ => accent
                    };
                }
                else if (key == ConsoleKey.D4)
                {
                    SaveSettings();
                    Console.WriteLine(
                        "\n  Settings saved.");
                    Thread.Sleep(700);
                }
            }
        }

        // ==========================================
        // REPORT EXPORT
        // ==========================================

        static void ExportReport()
        {
            Console.Clear();
            Header();
            Section("EXPORT SYSTEM REPORT");

            try
            {
                MEMORYSTATUSEX? memory = GetMemory();

                double cpu = GetCpuUsage();

                var lines = new List<string>
                {
                    "CL34N PC INSPECT - SYSTEM REPORT",
                    "================================",
                    $"Generated: {DateTime.Now}",
                    "",
                    "SYSTEM",
                    $"Computer: {Environment.MachineName}",
                    $"Windows: {Environment.OSVersion}",
                    $"Processor: {GetProcessorName()}",
                    $"Logical cores: {Environment.ProcessorCount}",
                    $"Uptime: {GetUptime()}",
                    "",
                    "PERFORMANCE",
                    $"CPU usage: {cpu:F1}%",
                    $"Process count: {GetProcessCount()}",
                    $"Local IP: {GetLocalIP()}",
                    ""
                };

                if (memory != null)
                {
                    lines.Add(
                        $"RAM total: {memory.ullTotalPhys / 1073741824.0:F2} GB");

                    lines.Add(
                        $"RAM available: {memory.ullAvailPhys / 1073741824.0:F2} GB");

                    lines.Add(
                        $"RAM usage: {memory.dwMemoryLoad}%");
                }

                lines.Add("");
                lines.Add("TOP RAM PROCESSES");

                foreach (ProcessInfo process in
                    GetProcessSnapshot()
                    .OrderByDescending(p => p.MemoryMB)
                    .Take(10))
                {
                    lines.Add(
                        $"{process.Name} | PID {process.Id} | " +
                        $"{process.MemoryMB:F2} MB");
                }

                lines.Add("");
                lines.Add("STORAGE");

                foreach (DriveInfo drive in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!drive.IsReady ||
                            drive.DriveType != DriveType.Fixed)
                            continue;

                        lines.Add(
                            $"{drive.Name} | " +
                            $"{drive.TotalSize / 1073741824.0:F2} GB total | " +
                            $"{drive.AvailableFreeSpace / 1073741824.0:F2} GB free");
                    }
                    catch { }
                }

                string folder = Path.Combine(
                    Environment.GetFolderPath(
                        Environment.SpecialFolder.MyDocuments),
                    "CL34N PC INSPECT Reports");

                Directory.CreateDirectory(folder);

                string file = Path.Combine(
                    folder,
                    $"CLN_Report_{DateTime.Now:yyyyMMdd_HHmmss}.txt");

                File.WriteAllLines(file, lines);

                Console.ForegroundColor = ConsoleColor.Green;

                Console.WriteLine(
                    "\n  Report exported successfully!");

                Console.ResetColor();

                Console.WriteLine(
                    $"\n  Location: {file}");
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"\n  Export failed: {ex.Message}");
            }

            Pause();
        }

        // ==========================================
        // INTERFACE
        // ==========================================

        static void Header()
        {
            Console.ForegroundColor = accent;

            Console.WriteLine(@"
   C L N

       P C   I N S P E C T

");

            Console.ResetColor();
        }

        static void Section(string title)
        {
            Console.ForegroundColor = accent;

            Console.WriteLine($"\n  [ {title} ]");

            Console.ForegroundColor = ConsoleColor.DarkGray;

            Console.WriteLine(
                "  ----------------------------------------");

            Console.ResetColor();
        }

        static void Pause()
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;

            Console.WriteLine(
                "\n  Press any key to continue...");

            Console.ResetColor();

            Console.ReadKey(true);
        }

        static ConsoleKey? WaitForKey(int seconds)
        {
            for (int i = 0; i < seconds * 10; i++)
            {
                Thread.Sleep(100);

                if (Console.KeyAvailable)
                    return Console.ReadKey(true).Key;
            }

            return null;
        }

        // ==========================================
        // MAIN MENU
        // ==========================================

        static void Main(string[] args)
        {
            Console.Title = "CL34N PC INSPECT";

            LoadSettings();

            try
            {
                Console.CursorVisible = false;

                while (true)
                {
                    Console.Clear();

                    Header();

                    Console.ForegroundColor = ConsoleColor.Green;

                    Console.WriteLine(
                        "  ● SYSTEM CONTROL CENTER ONLINE");

                    Console.ResetColor();

                    Section("MAIN MENU");

                    Console.WriteLine(
                        "  [1] Live System Monitor");

                    Console.WriteLine(
                        "  [2] Process Inspector");

                    Console.WriteLine(
                        "  [3] Hardware Information");

                    Console.WriteLine(
                        "  [4] Disk Inspector");

                    Console.WriteLine(
                        "  [5] Network Inspector");

                    Console.WriteLine(
                        "  [6] System Diagnostics");

                    Console.WriteLine(
                        "  [7] Performance History");

                    Console.WriteLine(
                        "  [8] Security Overview");

                    Console.WriteLine(
                        "  [9] Export System Report");

                    Console.WriteLine(
                        "  [0] Settings");

                    Console.WriteLine(
                        "  [Q] Exit");

                    Console.ForegroundColor =
                        ConsoleColor.DarkGray;

                    Console.WriteLine(
                        "\n  ----------------------------------------");

                    Console.WriteLine(
                        "  CLN SYSTEM | READY");

                    Console.ResetColor();

                    Console.Write("\n  Select module: ");

                    ConsoleKey key =
                        Console.ReadKey(true).Key;

                    switch (key)
                    {
                        case ConsoleKey.D1:
                        case ConsoleKey.NumPad1:
                            LiveMonitor();
                            break;

                        case ConsoleKey.D2:
                        case ConsoleKey.NumPad2:
                            ProcessInspector();
                            break;

                        case ConsoleKey.D3:
                        case ConsoleKey.NumPad3:
                            HardwareInspector();
                            break;

                        case ConsoleKey.D4:
                        case ConsoleKey.NumPad4:
                            DiskInspector();
                            break;

                        case ConsoleKey.D5:
                        case ConsoleKey.NumPad5:
                            NetworkInspector();
                            break;

                        case ConsoleKey.D6:
                        case ConsoleKey.NumPad6:
                            Diagnostics();
                            break;

                        case ConsoleKey.D7:
                        case ConsoleKey.NumPad7:
                            PerformanceMonitor();
                            break;

                        case ConsoleKey.D8:
                        case ConsoleKey.NumPad8:
                            SecurityOverview();
                            break;

                        case ConsoleKey.D9:
                        case ConsoleKey.NumPad9:
                            ExportReport();
                            break;

                        case ConsoleKey.D0:
                        case ConsoleKey.NumPad0:
                            SettingsMenu();
                            break;

                        case ConsoleKey.Q:
                            SaveSettings();
                            return;
                    }
                }
            }
            finally
            {
                Console.ResetColor();
                Console.CursorVisible = true;
            }
        }
    }
}
