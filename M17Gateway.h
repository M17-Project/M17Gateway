/*
*   Copyright (C) 2016,2018,2020,2021,2025 by Jonathan Naylor G4KLX
*
*   This program is free software; you can redistribute it and/or modify
*   it under the terms of the GNU General Public License as published by
*   the Free Software Foundation; either version 2 of the License, or
*   (at your option) any later version.
*
*   This program is distributed in the hope that it will be useful,
*   but WITHOUT ANY WARRANTY; without even the implied warranty of
*   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
*   GNU General Public License for more details.
*
*   You should have received a copy of the GNU General Public License
*   along with this program; if not, write to the Free Software
*   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
*/

#if !defined(M17Gateway_H)
#define	M17Gateway_H

#include "M17Network.h"
#include "APRSWriter.h"
#include "GPSHandler.h"
#include "Conf.h"
#include "Timer.h"

#include <cstdio>
#include <string>
#include <vector>
#include <deque>
#include <mutex>

#if !defined(_WIN32) && !defined(_WIN64)
#include <netdb.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#else
#include <winsock.h>
#endif

enum class M17_STATUS {
	NOTLINKED,
	LINKED,
	LINKING,
	UNLINKING,
	ECHO
};

class CM17Gateway
{
public:
	CM17Gateway(const std::string& file);
	~CM17Gateway();

	int run();

private:
	CConf            m_conf;
	M17_STATUS       m_status;
	M17_STATUS       m_oldStatus;
	CM17Network*     m_network;
	std::string      m_reflector;
	unsigned int     m_addrLen;
	sockaddr_storage m_addr;
	char             m_module;
	uint16_t         m_rfLinkId;
	CAPRSWriter*     m_writer;
	CGPSHandler*     m_gps;
	bool             m_legacy;
	unsigned char*   m_probe;
	unsigned int     m_probeLength;
	unsigned int     m_probeTries;
	CTimer           m_probeTimer;
	std::mutex       m_commandMutex;
	std::deque<std::string> m_commands;

	void createGPS();

	void startProbe();
	void sendProbe();
	void clockProbe(unsigned int ms);
	bool isProbeReply(const unsigned char* packet, unsigned int length);

	bool isLegacyReflector() const;
	std::string linkCallsign() const;
	static std::string trim(const std::string& callsign);
	static bool isBroadcast(const std::string& dst);
	void writeStream(unsigned char* buffer, const std::string& src, const std::string& dst);

	// MQTT
	void writeJSONStatus(const std::string& message);
	void writeJSONLink(const std::string& action, const std::string& reason);
	void queueCommand(const std::string& command);
	bool nextCommand(std::string& command);
	static void onCommand(const unsigned char* command, unsigned int length);
};

#endif
